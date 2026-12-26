package dynamic

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGRPCCodeUnmarshalJSONAndString(t *testing.T) {
	t.Parallel()

	cases := []struct {
		raw      string
		want     GRPCCode
		wantName string
		wantErr  bool
	}{
		{raw: "0", want: GRPCCodeOK, wantName: "OK"},
		{raw: "1", want: GRPCCodeCanceled, wantName: "Canceled"},
		{raw: "14", want: GRPCCodeUnavailable, wantName: "Unavailable"},
		{raw: "16", want: GRPCCodeUnauthenticated, wantName: "Unauthenticated"},
		{raw: `"OK"`, want: GRPCCodeOK, wantName: "OK"},
		{raw: `"CANCELLED"`, want: GRPCCodeCanceled, wantName: "Canceled"},
		{raw: `"CANCELED"`, want: GRPCCodeCanceled, wantName: "Canceled"},
		{raw: `"UNAVAILABLE"`, want: GRPCCodeUnavailable, wantName: "Unavailable"},
		{raw: `"UNIMPLEMENTED"`, want: GRPCCodeUnimplemented, wantName: "Unimplemented"},
		{raw: "null", want: GRPCCodeUnknown, wantName: "Unknown"},
		{raw: "foo", want: GRPCCodeUnknown, wantName: "Unknown", wantErr: true},
		{raw: `"NO_SUCH_CODE"`, want: GRPCCodeUnknown, wantName: "Unknown", wantErr: true},
	}

	for _, tc := range cases {
		code := GRPCCodeUnknown
		err := code.UnmarshalJSON([]byte(tc.raw))
		if tc.wantErr {
			require.Error(t, err, tc.raw)
		} else {
			require.NoError(t, err, tc.raw)
		}
		assert.Equal(t, tc.want, code, tc.raw)
		assert.Equal(t, tc.wantName, code.String(), tc.raw)
	}

	assert.Equal(t, "Code(99)", GRPCCode(99).String())
}
