package bridge

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/zivenyang/oiam/internal/v1"
)

type fields map[string]jsontext.Value

func (m fields) has(names ...string) bool {
	for _, name := range names {
		if _, found := m[name]; found {
			return true
		}
	}
	return false
}

func jsonHeader(h http.Header) bool {
	if len(h.Values("Content-Type")) != 1 || len(h.Values("Content-Encoding")) != 0 {
		return false
	}
	media, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	cs, ok := params["charset"]
	return err == nil && media == "application/json" && (!ok || strings.EqualFold(cs, "utf-8"))
}

func decode(r io.Reader, dst any, known ...string) fields {
	m, _ := readJSON(r, dst, known...)
	return m
}

// Keep transport failures separate from invalid JSON so an interrupted
// response can be retried safely before any fields are decoded.
func readJSON(r io.Reader, dst any, known ...string) (fields, error) {
	const maxBytes = v1.MaxJSONBytes
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	// v2 rejects malformed UTF-8, duplicate keys and trailing JSON. Track
	// presence separately to distinguish omitted, null and forbidden fields.
	var m fields
	if len(data) > maxBytes || json.Unmarshal(data, &m) != nil || m == nil {
		return nil, nil
	}
	for key, raw := range m {
		if strings.EqualFold(key, "constraints") {
			return nil, nil
		}
		for _, name := range known {
			if strings.EqualFold(key, name) && (key != name || raw.Kind() == 'n') {
				return nil, nil
			}
		}
	}
	if json.Unmarshal(data, dst) != nil {
		return nil, nil
	}
	return m, nil
}
