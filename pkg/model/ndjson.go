package model

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"io"
)

// NDJSONWriter streams ScanResult records as newline-delimited JSON via Go 1.27+ jsontext.
type NDJSONWriter struct {
	enc *jsontext.Encoder
}

// NewNDJSONWriter creates a streaming NDJSON encoder writing to w.
func NewNDJSONWriter(w io.Writer) *NDJSONWriter {
	return &NDJSONWriter{enc: jsontext.NewEncoder(w)}
}

// Write emits one ScanResult per JSON line.
func (nw *NDJSONWriter) Write(r ScanResult) error {
	return jsonv2.MarshalEncode(nw.enc, r)
}
