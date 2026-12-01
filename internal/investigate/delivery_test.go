package investigate

import (
	"strings"
	"testing"
)

func crlf(s string) []byte { return []byte(strings.ReplaceAll(s, "\n", "\r\n")) }

func TestDeliveryNotice(t *testing.T) {
	dsn := crlf(`From: Mail Delivery System <MAILER-DAEMON@mx.example>
To: abuse@brand.example
Subject: Undelivered Mail Returned to Sender
Message-ID: <bounce1@mx.example>
Content-Type: multipart/report; report-type=delivery-status; boundary="B"

--B
Content-Type: text/plain

This is the mail system. Your message could not be delivered.
--B
Content-Type: message/delivery-status

Final-Recipient: rfc822; abuse@host.example
Action: failed
--B
Content-Type: text/rfc822-headers

From: abuse@brand.example
To: abuse@host.example
Subject: Abuse report WP-1001
Message-ID: <letter-1@brand.example>
--B--
`)
	n := CheckDeliveryNotice(dsn)
	if !n.IsNotice || len(n.About) != 1 || n.About[0] != "<letter-1@brand.example>" {
		t.Fatalf("dsn = %+v", n)
	}
	exch := crlf(`From: postmaster@outlook.example
Subject: Undeliverable: Abuse report
In-Reply-To: <letter-2@brand.example>
Message-ID: <x@outlook.example>

Delivery has failed to these recipients.
`)
	if n := CheckDeliveryNotice(exch); !n.IsNotice || n.About[0] != "<letter-2@brand.example>" {
		t.Fatalf("exchange = %+v", n)
	}
	for _, raw := range []string{
		"From: Jane Reporter <jane@victim.example>\nSubject: Phishing site impersonating you\nMessage-ID: <r1@victim.example>\n\nPlease take this down.\n",
		"From: Mail Delivery Team <help@isp.example>\nSubject: Your weekly newsletter\n\nhello\n",
		// A person forwarding a bounce mentions "Undeliverable" but is a person.
		"From: Bob <bob@victim.example>\nSubject: Undeliverable: fwd\n\nsee below\n",
	} {
		if n := CheckDeliveryNotice(crlf(raw)); n.IsNotice {
			t.Errorf("flagged a person's mail: %q -> %+v", raw[:40], n)
		}
	}
	auto := crlf("From: Mailer <noreply@isp.example>\nAuto-Submitted: auto-replied\nSubject: Delivery Status Notification (Failure)\n\nfailed\n")
	if !CheckDeliveryNotice(auto).IsNotice {
		t.Error("auto-submitted DSN not flagged")
	}
}
