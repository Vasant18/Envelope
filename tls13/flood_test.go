package tls13

import (
	"io"
	"testing"

	"github.com/Vasant18/Envelope/record"
)

// A peer that sends nothing but records with no data keeps a Read busy for
// as long as it likes. A few are legitimate (tickets, an empty record); a
// long run is refused.
func TestAFloodOfRecordsWithNoDataIsRefused(t *testing.T) {
	send := func(c *rawClient, n int) {
		w := c.writer(c.clientApp)
		for i := 0; i < n; i++ {
			rec, err := c.clientApp.Seal(record.ApplicationData, nil, 0)
			if err != nil {
				return
			}
			if _, err := c.conn.Write(rec.Marshal()); err != nil {
				return
			}
		}
		w.Write(record.ApplicationData, []byte("data at last"))
	}

	t.Run("a run that is allowed", func(t *testing.T) {
		c, srv := established(t, nil)
		go send(c, maxUselessRecords-1)
		buf := make([]byte, 12)
		if _, err := io.ReadFull(srv, buf); err != nil || string(buf) != "data at last" {
			t.Fatalf("%q %v", buf, err)
		}
	})

	t.Run("a run that is too long", func(t *testing.T) {
		c, srv := established(t, nil)
		alert := make(chan *record.AlertError, 1)
		go func() { // the server's alert
			a, _ := c.alertFromServer()
			alert <- a
		}()
		go send(c, maxUselessRecords+5)
		_, err := srv.Read(make([]byte, 12))
		if d, ok := alertOf(err); !ok || d != record.UnexpectedMessage {
			t.Fatalf("%v", err)
		}
		if a := <-alert; a == nil || a.Description != record.UnexpectedMessage {
			t.Errorf("the client received %+v", a)
		}
	})
}
