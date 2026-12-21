package http3

import (
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/sagernet/quic-go"
)

func callMaybeReplaceErrorRecovering(err error) (out error, panicked any, stack []byte) {
	defer func() {
		if r := recover(); r != nil {
			panicked = r
			stack = debug.Stack()
		}
	}()
	out = maybeReplaceError(err)
	return out, panicked, stack
}

func errorHasNilDynamicValue(err error) bool {
	if err == nil {
		return false
	}
	v := reflect.ValueOf(err)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Ptr, reflect.Slice:
		return v.IsNil()
	}
	return false
}

// errorChainContainsTypedNil walks the unwrap chain without calling methods on
// a nil pointer. It detects the malformed error shapes below so the test can
// fail with a clear message instead of crashing inside errors.Is/As.
func errorChainContainsTypedNil(err error) bool {
	for err != nil {
		if errorHasNilDynamicValue(err) {
			return true
		}
		switch u := err.(type) {
		case interface{ Unwrap() error }:
			next := u.Unwrap()
			if next == err {
				return false
			}
			err = next
		case interface{ Unwrap() []error }:
			for _, child := range u.Unwrap() {
				if errorChainContainsTypedNil(child) {
					return true
				}
			}
			return false
		default:
			return false
		}
	}
	return false
}

// TestMaybeReplaceErrorDefendsAgainstTypedNil proves the cross-layer error
// conversion boundary never dereferences a nil pointer hidden in a non-nil
// error interface, and never turns such a malformed error into a false
// success. Before the fix, (*quic.StreamError)(nil) panicked at error.go:61.
func TestMaybeReplaceErrorDefendsAgainstTypedNil(t *testing.T) {
	cases := []struct {
		name    string
		makeErr func() error
	}{
		{
			name: "(*quic.StreamError)(nil)",
			makeErr: func() error {
				var e *quic.StreamError
				return e
			},
		},
		{
			name: "wrapped (*quic.StreamError)(nil)",
			makeErr: func() error {
				var e *quic.StreamError
				return fmt.Errorf("wrapped stream error: %w", error(e))
			},
		},
		{
			name: "(*quic.ApplicationError)(nil)",
			makeErr: func() error {
				var e *quic.ApplicationError
				return e
			},
		},
		{
			name: "wrapped (*quic.ApplicationError)(nil)",
			makeErr: func() error {
				var e *quic.ApplicationError
				return fmt.Errorf("wrapped application error: %w", error(e))
			},
		},
		{
			name: "(*http3.Error)(nil)",
			makeErr: func() error {
				var e *Error
				return e
			},
		},
		{
			name: "wrapped (*http3.Error)(nil)",
			makeErr: func() error {
				var e *Error
				return fmt.Errorf("wrapped http3 error: %w", error(e))
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			malformed := tc.makeErr()
			if malformed == nil {
				t.Fatal("test setup: makeErr returned an untyped nil")
			}
			if !strings.HasPrefix(tc.name, "wrapped ") && !errorHasNilDynamicValue(malformed) {
				t.Fatalf("test setup: malformed error has type %T, want an error with a nil dynamic value", malformed)
			}
			out, panicked, stack := callMaybeReplaceErrorRecovering(malformed)
			if panicked != nil {
				t.Logf("maybeReplaceError panicked for %s: %v\n%s", tc.name, panicked, stack)
				t.Fatalf("maybeReplaceError panicked for %s: %v", tc.name, panicked)
			}
			if out == nil {
				t.Fatal("maybeReplaceError turned a malformed non-nil error into nil (false success)")
			}
			if errorHasNilDynamicValue(out) {
				t.Fatalf("maybeReplaceError returned a typed-nil error (%T)", out)
			}
			if errorChainContainsTypedNil(out) {
				t.Fatalf("maybeReplaceError returned an error whose unwrap chain still contains a typed nil (%T)", out)
			}
			if out.Error() == "" {
				t.Fatalf("maybeReplaceError returned an error with an empty Error() string (%T)", out)
			}
			if errors.Is(out, io.EOF) {
				t.Fatalf("maybeReplaceError reported io.EOF for malformed error: %v", out)
			}
			if errors.Is(out, net.ErrClosed) {
				t.Fatalf("maybeReplaceError reported net.ErrClosed for malformed error: %v", out)
			}
			if e, ok := errors.AsType[*quic.StreamError](out); ok && e == nil {
				t.Fatalf("maybeReplaceError result still unwraps to a nil *quic.StreamError: %T", out)
			}
			if e, ok := errors.AsType[*quic.ApplicationError](out); ok && e == nil {
				t.Fatalf("maybeReplaceError result still unwraps to a nil *quic.ApplicationError: %T", out)
			}
			if e, ok := errors.AsType[*Error](out); ok && e == nil {
				t.Fatalf("maybeReplaceError result still unwraps to a nil *http3.Error: %T", out)
			}
		})
	}
}

// TestMaybeReplaceErrorPreservesContracts locks the normal conversion
// contract: EOF, plain errors and already-converted errors pass through
// unchanged; StreamError and ApplicationError become *Error with the same
// remote flag, error code and message and keep the original error in the
// Unwrap chain.
func TestMaybeReplaceErrorPreservesContracts(t *testing.T) {
	if got := maybeReplaceError(nil); got != nil {
		t.Fatalf("maybeReplaceError(nil) = %#v, want nil", got)
	}
	if got := maybeReplaceError(io.EOF); got != io.EOF {
		t.Fatalf("maybeReplaceError(io.EOF) = %#v, want io.EOF identity", got)
	}
	plain := errors.New("plain transport failure")
	if got := maybeReplaceError(plain); got != plain {
		t.Fatalf("maybeReplaceError(plain) = %#v, want the same error", got)
	}

	t.Run("remote StreamError", func(t *testing.T) {
		orig := &quic.StreamError{StreamID: 4, ErrorCode: 0x22, Remote: true}
		out := maybeReplaceError(orig)
		e, ok := out.(*Error)
		if !ok {
			t.Fatalf("maybeReplaceError(*quic.StreamError) returned %T, want *http3.Error", out)
		}
		if !e.Remote || e.ErrorCode != ErrCode(0x22) {
			t.Fatalf("converted Error = {Remote:%v ErrorCode:%#x}, want {true 0x22}", e.Remote, uint64(e.ErrorCode))
		}
		if e.Unwrap() != orig {
			t.Fatal("converted Error does not unwrap to the original StreamError")
		}
		if got, ok := errors.AsType[*quic.StreamError](out); !ok || got != orig {
			t.Fatal("errors.AsType[*quic.StreamError] did not find the original StreamError")
		}
		if !errors.Is(out, orig) {
			t.Fatal("errors.Is(out, original StreamError) = false, want true")
		}
		if e.Error() == "" {
			t.Fatal("converted Error has an empty message")
		}
	})

	t.Run("local StreamError", func(t *testing.T) {
		orig := &quic.StreamError{StreamID: 8, ErrorCode: 0x10c, Remote: false}
		out := maybeReplaceError(orig)
		e, ok := out.(*Error)
		if !ok {
			t.Fatalf("maybeReplaceError(*quic.StreamError) returned %T, want *http3.Error", out)
		}
		if e.Remote || e.ErrorCode != ErrCode(0x10c) {
			t.Fatalf("converted Error = {Remote:%v ErrorCode:%#x}, want {false 0x10c}", e.Remote, uint64(e.ErrorCode))
		}
		if e.Unwrap() != orig {
			t.Fatal("converted Error does not unwrap to the original local StreamError")
		}
	})

	t.Run("wrapped StreamError", func(t *testing.T) {
		orig := &quic.StreamError{StreamID: 12, ErrorCode: 0x99, Remote: true}
		wrapped := fmt.Errorf("outer: %w", orig)
		out := maybeReplaceError(wrapped)
		e, ok := out.(*Error)
		if !ok {
			t.Fatalf("maybeReplaceError(wrapped *quic.StreamError) returned %T, want *http3.Error", out)
		}
		if !e.Remote || e.ErrorCode != ErrCode(0x99) {
			t.Fatalf("converted Error = {Remote:%v ErrorCode:%#x}, want {true 0x99}", e.Remote, uint64(e.ErrorCode))
		}
		if e.Unwrap() != wrapped {
			t.Fatal("converted Error does not unwrap to the wrapper error")
		}
		if got, ok := errors.AsType[*quic.StreamError](out); !ok || got != orig {
			t.Fatal("errors.AsType[*quic.StreamError] did not find the wrapped StreamError")
		}
		if !errors.Is(out, orig) {
			t.Fatal("errors.Is(out, wrapped StreamError) = false, want true")
		}
	})

	t.Run("ApplicationError", func(t *testing.T) {
		orig := &quic.ApplicationError{Remote: true, ErrorCode: 0x123, ErrorMessage: "boom"}
		out := maybeReplaceError(orig)
		e, ok := out.(*Error)
		if !ok {
			t.Fatalf("maybeReplaceError(*quic.ApplicationError) returned %T, want *http3.Error", out)
		}
		if !e.Remote || e.ErrorCode != ErrCode(0x123) || e.ErrorMessage != "boom" {
			t.Fatalf("converted Error = {Remote:%v ErrorCode:%#x Message:%q}", e.Remote, uint64(e.ErrorCode), e.ErrorMessage)
		}
		if e.Unwrap() != orig {
			t.Fatal("converted Error does not unwrap to the original ApplicationError")
		}
		if got, ok := errors.AsType[*quic.ApplicationError](out); !ok || got != orig {
			t.Fatal("errors.AsType[*quic.ApplicationError] did not find the original ApplicationError")
		}
	})

	t.Run("already converted Error", func(t *testing.T) {
		inner := &quic.StreamError{StreamID: 16, ErrorCode: 0x77, Remote: true}
		orig := &Error{Remote: true, ErrorCode: 0x77, err: inner}
		if got := maybeReplaceError(orig); got != orig {
			t.Fatalf("maybeReplaceError(*http3.Error) = %#v, want the same error", got)
		}
		wrapped := fmt.Errorf("outer: %w", orig)
		if got := maybeReplaceError(wrapped); got != wrapped {
			t.Fatalf("maybeReplaceError(wrapped *http3.Error) = %#v, want the same error", got)
		}
	})
}
