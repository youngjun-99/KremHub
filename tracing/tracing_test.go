package tracing

import (
	"context"
	"testing"

	"go.opentelemetry.io/otel"
)

// Clients send these headers before they sign in, so only what is used may be
// parsed.
func TestOnlyTraceContextIsReadFromRequests(t *testing.T) {
	t.Setenv("OTEL_TRACES_EXPORTER", "none")
	if err := InitOpenTelemetry(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, field := range otel.GetTextMapPropagator().Fields() {
		if field != "traceparent" && field != "tracestate" {
			t.Errorf("header %q is parsed", field)
		}
	}
}
