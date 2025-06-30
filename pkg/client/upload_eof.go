package client

import (
	"encoding/json"
	"io"
	"time"
)

// Leave time for the receiver to return its result when it cannot use EOF as the upload boundary.
func uploadDataDuration(seconds int, ack map[string]string) time.Duration {
	d := time.Duration(seconds) * time.Second
	if ack["upload-eof"] != "true" {
		d -= 200 * time.Millisecond
	}
	return d
}

func encodeUploadRequest(w io.Writer, request interface{}) error {
	data, err := json.Marshal(request)
	if err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(data, &fields); err != nil {
		return err
	}
	fields["upload-eof"] = json.RawMessage("true")
	return json.NewEncoder(w).Encode(fields)
}
