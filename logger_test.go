package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
)

var timeZero time.Time

// failing is a handler that is enabled from minLevel and fails every record.
type failing struct{ minLevel slog.Level }

func (f failing) Enabled(_ context.Context, l slog.Level) bool { return l >= f.minLevel }
func (failing) Handle(context.Context, slog.Record) error      { return errors.New("sink down") }
func (f failing) WithAttrs([]slog.Attr) slog.Handler           { return f }
func (f failing) WithGroup(string) slog.Handler                { return f }

func TestNewLoggerWritesInfoAndAboveToItsOutput(t *testing.T) {
	for _, exporting := range []bool{false, true} {
		var out bytes.Buffer
		log := newLogger(Publisher, exporting, &out)
		log.Debug("debug line")
		log.With("app", "qits-certificates").WithGroup("anchor").Info("info line", "id", "a1")
		log.Error("error line")
		got := out.String()
		if strings.Contains(got, "debug line") {
			t.Errorf("exporting=%v: DEBUG reached the output:\n%s", exporting, got)
		}
		for _, want := range []string{"msg=\"info line\" app=qits-certificates anchor.id=a1", "level=ERROR msg=\"error line\""} {
			if !strings.Contains(got, want) {
				t.Errorf("exporting=%v: output lacks %q:\n%s", exporting, want, got)
			}
		}
		_, fanout := log.Handler().(fanoutHandler)
		if fanout != exporting {
			t.Errorf("exporting=%v: handler is %T", exporting, log.Handler())
		}
	}
}

func TestFanoutHandler(t *testing.T) {
	var a, b bytes.Buffer
	textA := slog.NewTextHandler(&a, &slog.HandlerOptions{Level: slog.LevelInfo})
	textB := slog.NewTextHandler(&b, &slog.HandlerOptions{Level: slog.LevelWarn})
	ctx := context.Background()

	t.Run("enabled when any handler is", func(t *testing.T) {
		f := fanoutHandler{handlers: []slog.Handler{textA, textB}}
		if !f.Enabled(ctx, slog.LevelInfo) || f.Enabled(ctx, slog.LevelDebug) {
			t.Fatal("Enabled must be the OR of the handlers")
		}
		if (fanoutHandler{}).Enabled(ctx, slog.LevelError) {
			t.Fatal("no handlers: nothing is enabled")
		}
	})

	t.Run("each record reaches only the handlers enabled for it", func(t *testing.T) {
		a.Reset()
		b.Reset()
		log := slog.New(fanoutHandler{handlers: []slog.Handler{textA, textB}}).With("k", "v").WithGroup("g")
		log.Info("info", "x", 1)
		log.Warn("warn", "x", 2)
		if !strings.Contains(a.String(), "msg=info k=v g.x=1") || !strings.Contains(a.String(), "msg=warn k=v g.x=2") {
			t.Fatalf("handler A got:\n%s", a.String())
		}
		if strings.Contains(b.String(), "msg=info") || !strings.Contains(b.String(), "msg=warn k=v g.x=2") {
			t.Fatalf("handler B got:\n%s", b.String())
		}
	})

	t.Run("a failing handler does not stop the others, and its error is returned", func(t *testing.T) {
		a.Reset()
		f := fanoutHandler{handlers: []slog.Handler{failing{minLevel: slog.LevelInfo}, textA, failing{minLevel: slog.LevelError}}}
		rec := slog.NewRecord(timeZero, slog.LevelInfo, "kept", 0)
		err := f.Handle(ctx, rec)
		if err == nil || err.Error() != "sink down" {
			t.Fatalf("Handle = %v, want the one enabled failure", err)
		}
		if !strings.Contains(a.String(), "msg=kept") {
			t.Fatalf("the healthy handler lost the record:\n%s", a.String())
		}
		if err := (fanoutHandler{handlers: []slog.Handler{textA}}).Handle(ctx, rec); err != nil {
			t.Fatalf("Handle = %v with healthy handlers", err)
		}
	})
}
