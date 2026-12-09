package ai

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	keychainService = "qaudit-ai"
	keychainAccount = "secrets"
	masterKeyFile   = ".master.key"
	secretsEncFile  = "ai-secrets.enc"
)

// secretKeys defines the canonical keys stored inside the secret map.
const (
	secretAnthropicAPIKey   = "anthropic.api_key"
	secretOpenAIAPIKey      = "openai.api_key"
	secretGeminiAPIKey      = "gemini.api_key"
	secretBedrockAPIKey     = "bedrock.api_key"
	secretBedrockAccessKey  = "bedrock.aws_access_key_id"
	secretBedrockSecretKey  = "bedrock.aws_secret_access_key"
	secretBedrockSessionTok = "bedrock.aws_session_token"
	secretOllamaAPIKey      = "ollama.api_key"
	secretLMStudioAPIKey    = "lmstudio.api_key"
)

type secretStore struct {
	configDir   string
	backend     string // "keychain" or "encrypted_file"
	useKeychain bool
}

func newSecretStore(configDir string, disableKeychain bool) (*secretStore, error) {
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return nil, fmt.Errorf("create config dir: %w", err)
	}
	_ = os.Chmod(configDir, 0o700)

	s := &secretStore{
		configDir: configDir,
		backend:   "encrypted_file",
	}
	if !disableKeychain && keychainAvailable() {
		s.useKeychain = true
		s.backend = "keychain"
	}
	return s, nil
}

func keychainAvailable() bool {
	switch runtime.GOOS {
	case "darwin":
		info, err := os.Stat("/usr/bin/security")
		return err == nil && !info.IsDir()
	case "linux":
		if os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
			return false
		}
		_, err := exec.LookPath("secret-tool")
		return err == nil
	default:
		return false
	}
}

func (s *secretStore) Backend() string {
	return s.backend
}

func (s *secretStore) Load(ctx context.Context) (map[string]string, error) {
	if s.useKeychain {
		m, err := s.loadKeychain(ctx)
		if err == nil {
			return m, nil
		}
		// If keychain has no entry yet or failed, check encrypted file fallback
		// (which returns an empty map when no file exists).
	}
	return s.loadEncryptedFile()
}

func (s *secretStore) Save(ctx context.Context, secrets map[string]string) error {
	cleaned := make(map[string]string, len(secrets))
	for k, v := range secrets {
		if strings.TrimSpace(v) != "" {
			cleaned[k] = v
		}
	}
	if s.useKeychain {
		if err := s.saveKeychain(ctx, cleaned); err == nil {
			return nil
		}
	}
	return s.saveEncryptedFile(cleaned)
}

var errSecretNotFound = errors.New("secret not found")

func (s *secretStore) loadKeychain(ctx context.Context) (map[string]string, error) {
	var raw string
	switch runtime.GOOS {
	case "darwin":
		cmd := exec.CommandContext(ctx, "/usr/bin/security", "-i")
		cmd.Stdin = strings.NewReader(fmt.Sprintf("find-generic-password -a %s -s %s -w\n", keychainAccount, keychainService))
		out, err := cmd.Output()
		if err != nil {
			return nil, errSecretNotFound
		}
		raw = strings.TrimSpace(string(out))
	case "linux":
		cmd := exec.CommandContext(ctx, "secret-tool", "lookup", "service", keychainService, "account", keychainAccount)
		out, err := cmd.Output()
		if err != nil {
			return nil, errSecretNotFound
		}
		raw = strings.TrimSpace(string(out))
	default:
		return nil, errSecretNotFound
	}
	if raw == "" {
		return map[string]string{}, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("decode keychain payload: %w", err)
	}
	var m map[string]string
	if err := json.Unmarshal(decoded, &m); err != nil {
		return nil, fmt.Errorf("unmarshal keychain payload: %w", err)
	}
	if m == nil {
		m = map[string]string{}
	}
	return m, nil
}

func (s *secretStore) saveKeychain(ctx context.Context, secrets map[string]string) error {
	payload, err := json.Marshal(secrets)
	if err != nil {
		return err
	}
	encoded := base64.StdEncoding.EncodeToString(payload)

	switch runtime.GOOS {
	case "darwin":
		cmd := exec.CommandContext(ctx, "/usr/bin/security", "-i")
		// Pass secret via stdin (-i interactive mode) so it never appears in argv.
		cmd.Stdin = strings.NewReader(fmt.Sprintf("add-generic-password -U -a %s -s %s -w %s\n", keychainAccount, keychainService, encoded))
		return cmd.Run()
	case "linux":
		cmd := exec.CommandContext(ctx, "secret-tool", "store", "--label=qaudit AI secrets", "service", keychainService, "account", keychainAccount)
		cmd.Stdin = strings.NewReader(encoded)
		return cmd.Run()
	default:
		return errors.New("keychain unsupported on this OS")
	}
}

func (s *secretStore) masterKeyPath() string {
	return filepath.Join(s.configDir, masterKeyFile)
}

func (s *secretStore) secretsPath() string {
	return filepath.Join(s.configDir, secretsEncFile)
}

func (s *secretStore) loadOrCreateMasterKey() ([]byte, error) {
	keyPath := s.masterKeyPath()
	raw, err := os.ReadFile(keyPath)
	if err == nil {
		if len(raw) != 32 {
			return nil, fmt.Errorf("invalid master key length %d (expected 32)", len(raw))
		}
		return raw, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("generate master key: %w", err)
	}
	if err := writeFileAtomic(keyPath, key, 0o600); err != nil {
		return nil, fmt.Errorf("write master key: %w", err)
	}
	return key, nil
}

func (s *secretStore) loadEncryptedFile() (map[string]string, error) {
	encPath := s.secretsPath()
	blob, err := os.ReadFile(encPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]string{}, nil
		}
		return nil, err
	}
	key, err := s.loadOrCreateMasterKey()
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, nil, blob, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt secrets: %w", err)
	}
	var m map[string]string
	if err := json.Unmarshal(plaintext, &m); err != nil {
		return nil, fmt.Errorf("unmarshal decrypted secrets: %w", err)
	}
	if m == nil {
		m = map[string]string{}
	}
	return m, nil
}

func (s *secretStore) saveEncryptedFile(secrets map[string]string) error {
	key, err := s.loadOrCreateMasterKey()
	if err != nil {
		return err
	}
	plaintext, err := json.Marshal(secrets)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return err
	}
	sealed := gcm.Seal(nil, nil, plaintext, nil)
	return writeFileAtomic(s.secretsPath(), sealed, 0o600)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return os.Chmod(path, perm)
}

func firstNonEmptyEnv(names ...string) string {
	for _, n := range names {
		if v := strings.TrimSpace(os.Getenv(n)); v != "" {
			return v
		}
	}
	return ""
}

// resolveAPIKey returns (value, source) for single-key cloud providers.
func resolveAPIKey(stored map[string]string, backend string, secretKey string, envVars ...string) (string, string) {
	if v := strings.TrimSpace(stored[secretKey]); v != "" {
		return v, backend
	}
	if v := firstNonEmptyEnv(envVars...); v != "" {
		return v, "env"
	}
	return "", "none"
}

// readAWSProfile reads credentials and region from standard ~/.aws/credentials and ~/.aws/config INI files.
func readAWSProfile(profile string) (accessKey, secretKey, sessionToken, region string, err error) {
	if strings.TrimSpace(profile) == "" {
		profile = firstNonEmptyEnv("AWS_PROFILE", "AWS_DEFAULT_PROFILE")
		if profile == "" {
			profile = "default"
		}
	}

	home, homeErr := os.UserHomeDir()
	credsPath := strings.TrimSpace(os.Getenv("AWS_SHARED_CREDENTIALS_FILE"))
	if credsPath == "" && homeErr == nil {
		credsPath = filepath.Join(home, ".aws", "credentials")
	}
	configPath := strings.TrimSpace(os.Getenv("AWS_CONFIG_FILE"))
	if configPath == "" && homeErr == nil {
		configPath = filepath.Join(home, ".aws", "config")
	}

	if credsPath != "" {
		if kv, parseErr := parseINIProfile(credsPath, profile, false); parseErr == nil {
			accessKey = kv["aws_access_key_id"]
			secretKey = kv["aws_secret_access_key"]
			sessionToken = kv["aws_session_token"]
			if r := kv["region"]; r != "" {
				region = r
			}
		}
	}
	if configPath != "" {
		if kv, parseErr := parseINIProfile(configPath, profile, true); parseErr == nil {
			if accessKey == "" {
				accessKey = kv["aws_access_key_id"]
			}
			if secretKey == "" {
				secretKey = kv["aws_secret_access_key"]
			}
			if sessionToken == "" {
				sessionToken = kv["aws_session_token"]
			}
			if region == "" {
				region = kv["region"]
			}
		}
	}

	if accessKey == "" || secretKey == "" {
		return "", "", "", region, fmt.Errorf("AWS profile %q credentials not found", profile)
	}
	return accessKey, secretKey, sessionToken, region, nil
}

func parseINIProfile(path, profile string, isConfig bool) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	inSection := false
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sec := strings.TrimSpace(line[1 : len(line)-1])
			if isConfig && sec != "default" {
				sec = strings.TrimSpace(strings.TrimPrefix(sec, "profile "))
			}
			inSection = (sec == profile)
			continue
		}
		if !inSection {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(strings.ToLower(k))] = strings.TrimSpace(v)
	}
	return out, scanner.Err()
}
