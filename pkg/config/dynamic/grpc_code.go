package dynamic

import (
	"fmt"
	"strconv"
)

// GRPCCode represents a standard gRPC status code (uint32, 0..16 per the
// gRPC status specification) with zero external gRPC SDK dependency.
type GRPCCode uint32

const (
	GRPCCodeOK                 GRPCCode = 0
	GRPCCodeCanceled           GRPCCode = 1
	GRPCCodeUnknown            GRPCCode = 2
	GRPCCodeInvalidArgument    GRPCCode = 3
	GRPCCodeDeadlineExceeded   GRPCCode = 4
	GRPCCodeNotFound           GRPCCode = 5
	GRPCCodeAlreadyExists      GRPCCode = 6
	GRPCCodePermissionDenied   GRPCCode = 7
	GRPCCodeResourceExhausted  GRPCCode = 8
	GRPCCodeFailedPrecondition GRPCCode = 9
	GRPCCodeAborted            GRPCCode = 10
	GRPCCodeOutOfRange         GRPCCode = 11
	GRPCCodeUnimplemented      GRPCCode = 12
	GRPCCodeInternal           GRPCCode = 13
	GRPCCodeUnavailable        GRPCCode = 14
	GRPCCodeDataLoss           GRPCCode = 15
	GRPCCodeUnauthenticated    GRPCCode = 16
)

var grpcCodeToName = map[GRPCCode]string{
	GRPCCodeOK:                 "OK",
	GRPCCodeCanceled:           "Canceled",
	GRPCCodeUnknown:            "Unknown",
	GRPCCodeInvalidArgument:    "InvalidArgument",
	GRPCCodeDeadlineExceeded:   "DeadlineExceeded",
	GRPCCodeNotFound:           "NotFound",
	GRPCCodeAlreadyExists:      "AlreadyExists",
	GRPCCodePermissionDenied:   "PermissionDenied",
	GRPCCodeResourceExhausted:  "ResourceExhausted",
	GRPCCodeFailedPrecondition: "FailedPrecondition",
	GRPCCodeAborted:            "Aborted",
	GRPCCodeOutOfRange:         "OutOfRange",
	GRPCCodeUnimplemented:      "Unimplemented",
	GRPCCodeInternal:           "Internal",
	GRPCCodeUnavailable:        "Unavailable",
	GRPCCodeDataLoss:           "DataLoss",
	GRPCCodeUnauthenticated:    "Unauthenticated",
}

var grpcNameToCode = map[string]GRPCCode{
	"OK":                  GRPCCodeOK,
	"CANCELLED":           GRPCCodeCanceled,
	"CANCELED":            GRPCCodeCanceled,
	"UNKNOWN":             GRPCCodeUnknown,
	"INVALID_ARGUMENT":    GRPCCodeInvalidArgument,
	"DEADLINE_EXCEEDED":   GRPCCodeDeadlineExceeded,
	"NOT_FOUND":           GRPCCodeNotFound,
	"ALREADY_EXISTS":      GRPCCodeAlreadyExists,
	"PERMISSION_DENIED":   GRPCCodePermissionDenied,
	"RESOURCE_EXHAUSTED":  GRPCCodeResourceExhausted,
	"FAILED_PRECONDITION": GRPCCodeFailedPrecondition,
	"ABORTED":             GRPCCodeAborted,
	"OUT_OF_RANGE":        GRPCCodeOutOfRange,
	"UNIMPLEMENTED":       GRPCCodeUnimplemented,
	"INTERNAL":            GRPCCodeInternal,
	"UNAVAILABLE":         GRPCCodeUnavailable,
	"DATA_LOSS":           GRPCCodeDataLoss,
	"UNAUTHENTICATED":     GRPCCodeUnauthenticated,
}

// String returns the canonical human-readable name for the gRPC status code.
func (c GRPCCode) String() string {
	if name, ok := grpcCodeToName[c]; ok {
		return name
	}
	return "Code(" + strconv.FormatUint(uint64(c), 10) + ")"
}

// UnmarshalJSON decodes either a JSON integer (0..MaxUint32) or a JSON string
// canonical gRPC status name (e.g. "OK", "UNAVAILABLE") into c.
func (c *GRPCCode) UnmarshalJSON(b []byte) error {
	if string(b) == "null" {
		return nil
	}
	if u, err := strconv.ParseUint(string(b), 10, 32); err == nil {
		*c = GRPCCode(u)
		return nil
	}
	s, err := strconv.Unquote(string(b))
	if err != nil {
		return fmt.Errorf("invalid gRPC code %q: %w", string(b), err)
	}
	if code, ok := grpcNameToCode[s]; ok {
		*c = code
		return nil
	}
	return fmt.Errorf("unknown gRPC code %q", s)
}
