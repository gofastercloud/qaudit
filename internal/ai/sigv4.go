package ai

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// signAWSV4 signs req using AWS Signature Version 4 (HMAC-SHA256 only, FIPS 140-3 safe).
func signAWSV4(req *http.Request, body []byte, accessKey, secretKey, sessionToken, region, service string, now time.Time) error {
	if accessKey == "" || secretKey == "" {
		return errors.New("AWS access key and secret key are required for SigV4 signing")
	}
	if region == "" {
		region = "us-east-1"
	}
	if service == "" {
		service = "bedrock"
	}

	utc := now.UTC()
	amzDate := utc.Format("20060102T150405Z")
	dateStamp := utc.Format("20060102")

	host := req.Host
	if host == "" {
		host = req.URL.Host
		req.Host = host
	}

	payloadHash := sha256Hex(body)
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", sessionToken)
	}

	canonicalURI := awsCanonicalURI(req.URL.Path)
	canonicalQuery := awsCanonicalQuery(req.URL.Query())

	headerMap := make(map[string]string)
	for k, vals := range req.Header {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "authorization" || lk == "user-agent" {
			continue
		}
		trimmed := make([]string, 0, len(vals))
		for _, v := range vals {
			trimmed = append(trimmed, collapseSpaces(strings.TrimSpace(v)))
		}
		headerMap[lk] = strings.Join(trimmed, ",")
	}
	headerMap["host"] = host

	headerNames := make([]string, 0, len(headerMap))
	for k := range headerMap {
		headerNames = append(headerNames, k)
	}
	sort.Strings(headerNames)

	var canonicalHeaders strings.Builder
	for _, k := range headerNames {
		canonicalHeaders.WriteString(k)
		canonicalHeaders.WriteByte(':')
		canonicalHeaders.WriteString(headerMap[k])
		canonicalHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(headerNames, ";")

	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	credentialScope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, region, service)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credentialScope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")

	signingKey := deriveAWSV4Key(secretKey, dateStamp, region, service)
	signature := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))

	authHeader := fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, credentialScope, signedHeaders, signature,
	)
	req.Header.Set("Authorization", authHeader)
	return nil
}

func deriveAWSV4Key(secretKey, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secretKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func awsCanonicalURI(path string) string {
	if path == "" {
		return "/"
	}
	segments := strings.Split(path, "/")
	for i, seg := range segments {
		segments[i] = awsURIEscape(seg)
	}
	res := strings.Join(segments, "/")
	if !strings.HasPrefix(res, "/") {
		res = "/" + res
	}
	return res
}

func awsCanonicalQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var parts []string
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		ek := awsURIEscape(k)
		for _, v := range vals {
			parts = append(parts, ek+"="+awsURIEscape(v))
		}
	}
	return strings.Join(parts, "&")
}

func awsURIEscape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func collapseSpaces(s string) string {
	if !strings.Contains(s, "  ") && !strings.Contains(s, "\t") {
		return s
	}
	return strings.Join(strings.Fields(s), " ")
}

// decodeBedrockEventStream decodes AWS EventStream binary frames from Bedrock ConverseStream.
func decodeBedrockEventStream(r io.Reader, onDelta func(text string) error) error {
	var prelude [12]byte
	for {
		_, err := io.ReadFull(r, prelude[:])
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("read eventstream prelude: %w", err)
		}

		totalLen := binary.BigEndian.Uint32(prelude[0:4])
		headersLen := binary.BigEndian.Uint32(prelude[4:8])
		preludeCRC := binary.BigEndian.Uint32(prelude[8:12])

		if crc32.ChecksumIEEE(prelude[0:8]) != preludeCRC {
			return errors.New("eventstream prelude CRC mismatch")
		}
		if totalLen < 16 || headersLen > totalLen-16 {
			return fmt.Errorf("invalid eventstream frame lengths total=%d headers=%d", totalLen, headersLen)
		}

		rest := make([]byte, totalLen-12)
		if _, err := io.ReadFull(r, rest); err != nil {
			return fmt.Errorf("read eventstream frame body: %w", err)
		}

		msgCRC := binary.BigEndian.Uint32(rest[len(rest)-4:])
		crcCheck := crc32.NewIEEE()
		_, _ = crcCheck.Write(prelude[:])
		_, _ = crcCheck.Write(rest[:len(rest)-4])
		if crcCheck.Sum32() != msgCRC {
			return errors.New("eventstream message CRC mismatch")
		}

		headersBytes := rest[:headersLen]
		payload := rest[headersLen : len(rest)-4]

		headers, err := parseEventStreamHeaders(headersBytes)
		if err != nil {
			return err
		}

		msgType := headers[":message-type"]
		if msgType == "exception" {
			var errObj struct {
				Message string `json:"message"`
			}
			_ = json.Unmarshal(payload, &errObj)
			msg := errObj.Message
			if msg == "" {
				msg = string(payload)
			}
			return fmt.Errorf("bedrock stream exception (%s): %s", headers[":exception-type"], msg)
		}

		if headers[":event-type"] == "contentBlockDelta" && len(payload) > 0 {
			var evt struct {
				Delta struct {
					Text string `json:"text"`
				} `json:"delta"`
			}
			if err := json.Unmarshal(payload, &evt); err == nil && evt.Delta.Text != "" {
				if err := onDelta(evt.Delta.Text); err != nil {
					return err
				}
			}
		}
	}
}

func parseEventStreamHeaders(b []byte) (map[string]string, error) {
	headers := make(map[string]string)
	i := 0
	for i < len(b) {
		nameLen := int(b[i])
		i++
		if i+nameLen+1 > len(b) {
			return nil, errors.New("truncated eventstream header name")
		}
		name := string(b[i : i+nameLen])
		i += nameLen

		valType := b[i]
		i++
		switch valType {
		case 0, 1: // bool true / false (no value bytes)
		case 2: // byte
			i++
		case 3: // int16
			i += 2
		case 4: // int32
			i += 4
		case 5, 8: // int64 / timestamp
			i += 8
		case 6, 7: // bytes / string
			if i+2 > len(b) {
				return nil, errors.New("truncated eventstream header length")
			}
			valLen := int(binary.BigEndian.Uint16(b[i : i+2]))
			i += 2
			if i+valLen > len(b) {
				return nil, errors.New("truncated eventstream header value")
			}
			if valType == 7 {
				headers[name] = string(b[i : i+valLen])
			}
			i += valLen
		case 9: // uuid
			i += 16
		default:
			return nil, fmt.Errorf("unsupported eventstream header type %d", valType)
		}
	}
	return headers, nil
}
