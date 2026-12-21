package bridge

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"io"
	"mime"
	"net/http"
	"strings"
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

// v2 rejects malformed UTF-8, duplicate keys (including extensions), trailing
// JSON and fractional versions. Retain member presence to distinguish omission
// from null, zero and forbidden combinations. Do not fold aliases into fields.
func decode(r io.Reader, dst any, known ...string) fields {
	const maxBytes = 16 << 10
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	var m fields
	if err != nil || len(data) > maxBytes || json.Unmarshal(data, &m) != nil || m == nil {
		return nil
	}
	for key, raw := range m {
		if strings.EqualFold(key, "constraints") {
			return nil
		}
		for _, name := range known {
			if strings.EqualFold(key, name) && (key != name || raw.Kind() == 'n') {
				return nil
			}
		}
	}
	if json.Unmarshal(data, dst) != nil {
		return nil
	}
	return m
}
