package http3

import (
	"errors"
	"fmt"

	"github.com/sagernet/quic-go"
)

// Error is returned, possibly wrapped, by [Stream] and [RequestStream] operations,
// [ClientConn.OpenRequestStream], [Transport.RoundTrip], [Transport.RoundTripOpt], and
// [ClientConn.RoundTrip] for HTTP clients, and from request-body reads and response
// writes inside HTTP handlers for HTTP servers, when an HTTP/3 error occurs.
// See section 8 of RFC 9114.
//
// An Error returned by this package wraps a [quic.StreamError] for stream
// cancellations or a [quic.ApplicationError] for connection closure.
// Other QUIC errors are returned without conversion to Error.
type Error struct {
	Remote       bool
	ErrorCode    ErrCode
	ErrorMessage string

	err error
}

var _ error = &Error{}

func (e *Error) Error() string {
	s := e.ErrorCode.string()
	if s == "" {
		s = fmt.Sprintf("H3 error (%#x)", uint64(e.ErrorCode))
	}
	// Usually errors are remote. Only make it explicit for local errors.
	if !e.Remote {
		s += " (local)"
	}
	if e.ErrorMessage != "" {
		s += ": " + e.ErrorMessage
	}
	return s
}

// Unwrap returns the underlying error.
func (e *Error) Unwrap() error { return e.err }

func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && e.ErrorCode == t.ErrorCode && e.Remote == t.Remote
}

// invalidNilError turns a nil pointer stored in a non-nil error interface
// into a regular printable error. Such a value is neither nil nor usable:
// calling Error/Unwrap on it panics, so it must never be returned to callers
// (and must not be mistaken for success). The result does not wrap the broken
// value, so unwrapping it can never reach the nil pointer again.
func invalidNilError(name string) error {
	return fmt.Errorf("http3: internal error: nil %s in error chain", name)
}

func maybeReplaceError(err error) error {
	if err == nil {
		return nil
	}
	if e, ok := errors.AsType[*Error](err); ok {
		if e == nil {
			return invalidNilError("*http3.Error")
		}
		return err
	}
	if e, ok := errors.AsType[*quic.StreamError](err); ok {
		if e == nil {
			return invalidNilError("*quic.StreamError")
		}
		return &Error{
			Remote:    e.Remote,
			ErrorCode: ErrCode(e.ErrorCode),
			err:       err,
		}
	}
	if e, ok := errors.AsType[*quic.ApplicationError](err); ok {
		if e == nil {
			return invalidNilError("*quic.ApplicationError")
		}
		return &Error{
			Remote:       e.Remote,
			ErrorCode:    ErrCode(e.ErrorCode),
			ErrorMessage: e.ErrorMessage,
			err:          err,
		}
	}
	return err
}
