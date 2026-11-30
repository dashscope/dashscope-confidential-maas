// Copyright (c) 2026 Alibaba Group and its affiliates

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at

//     http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package proxy

import (
	"bytes"
	"log"
	"net/http"
)

type bodyLogResponseWriter struct {
	http.ResponseWriter
	statusCode int
	body       bytes.Buffer
}

type bodyLogFlushResponseWriter struct {
	*bodyLogResponseWriter
	flusher http.Flusher
}

func (w *bodyLogResponseWriter) WriteHeader(statusCode int) {
	if w.statusCode != 0 {
		return
	}
	w.statusCode = statusCode
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *bodyLogResponseWriter) Write(data []byte) (int, error) {
	if w.statusCode == 0 {
		w.statusCode = http.StatusOK
	}
	written, err := w.ResponseWriter.Write(data)
	_, _ = w.body.Write(data[:written])
	return written, err
}

func (w *bodyLogFlushResponseWriter) Flush() {
	if w.statusCode == 0 {
		w.statusCode = http.StatusOK
	}
	w.flusher.Flush()
}

// logResponses preserves flushing and records each response exactly once.
func logResponses(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured := &bodyLogResponseWriter{ResponseWriter: w}
		if flusher, ok := w.(http.Flusher); ok {
			w = &bodyLogFlushResponseWriter{bodyLogResponseWriter: captured, flusher: flusher}
		} else {
			w = captured
		}
		defer func() {
			statusCode := captured.statusCode
			if statusCode == 0 {
				statusCode = http.StatusOK
			}
			log.Printf("[DEBUG] proxy HTTP response method=%s request_uri=%q status=%d body_bytes=%d body=%q", r.Method, r.URL.RequestURI(), statusCode, captured.body.Len(), captured.body.String())
		}()
		next.ServeHTTP(w, r)
	})
}
