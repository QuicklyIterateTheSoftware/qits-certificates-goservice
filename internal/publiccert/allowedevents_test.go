package publiccert

import (
	"testing"

	"qits.wohlben.eu/qits-eventstream-golib/eventrule"
)

// Every event of this service, and who acts on it (qits-5566).
func TestWhatMayGoOnQitsEvents(t *testing.T) {
	const holders = "every service that holds the certificate, which fetches the new one"
	eventrule.Check(t, eventKeep, map[string]eventrule.Event{
		EventCertificateIssued: {Kind: eventrule.Outcome, ActedOnBy: holders},
		EventCertificateExpiring: {Kind: eventrule.Request, ActedOnBy: holders,
			Although: map[string]string{"Expiring": "a warning to one holder that still has the old one, once a day"}},
	})
}
