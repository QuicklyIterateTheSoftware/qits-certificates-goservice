package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

// asItWas keeps what callers see where apicall writes and reads in another way: it ends an answer
// with a newline, and refuses a body that goes on after its JSON.
func asItWas(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			r = r.WithContext(r.Context())
			r.Body = io.NopCloser(&firstValue{body: io.LimitReader(r.Body, maxRequestBody)})
		}
		next.ServeHTTP(withoutNewline{w}, r)
	})
}

type withoutNewline struct{ http.ResponseWriter }

func (w withoutNewline) Write(p []byte) (int, error) {
	if n, err := w.ResponseWriter.Write(bytes.TrimSuffix(p, []byte("\n"))); err != nil {
		return n, err
	}
	return len(p), nil
}

// firstValue is the first JSON value of body, read when it is asked for, and the error of reading it.
type firstValue struct {
	body  io.Reader
	value *bytes.Reader
}

func (f *firstValue) Read(p []byte) (int, error) {
	if f.value == nil {
		var value json.RawMessage
		if err := json.NewDecoder(f.body).Decode(&value); err == io.EOF {
			return 0, errors.New("no body")
		} else if err != nil {
			return 0, err
		}
		f.value = bytes.NewReader(value)
	}
	return f.value.Read(p)
}
