package attack

// All lists the scenarios in the order they are taught: the record layer
// first, then the handshake, then what protocol cannot do.
func All() []Scenario {
	return []Scenario{
		{
			Name:   "bit-flip",
			Title:  "Change a bit of a protected record",
			Attack: "The attacker sits on the wire and changes one bit of an encrypted record: in the content, in the authentication tag, or in the header that travels in the clear.",
			Why:    "Every record is sealed with an AEAD whose tag covers the content and the record's own header. Any changed bit fails the tag, the receiver sends bad_record_mac and ends the connection, and no plaintext is released.",
			Run:    bitFlip,
		},
		{
			Name:   "replay",
			Title:  "Send a record twice",
			Attack: "The attacker records a record that carries an instruction (\"transfer 100 to alice\") and delivers it a second time.",
			Why:    "The nonce of a record is the IV XOR its 64-bit count, and the count is not sent: each end counts the records it has opened. The copy arrives where the count has moved on, opens under the wrong nonce and fails.",
			Run:    replay,
		},
		{
			Name:   "reorder",
			Title:  "Deliver two records in the wrong order",
			Attack: "The attacker holds the first record back and delivers it after the second.",
			Why:    "The same count: a record sealed as number 0 is opened as number 1 and fails. Order is protected without a sequence number on the wire.",
			Run:    reorder,
		},
		{
			Name:   "drop",
			Title:  "Drop a record from the middle of a stream",
			Attack: "The attacker silently removes the second of three records.",
			Why:    "The third record is sealed as number 2 and opened as number 1. A missing record is not a gap the receiver tolerates; it is a failed tag.",
			Run:    drop,
		},
		{
			Name:   "truncate",
			Title:  "Cut a conversation short",
			Attack: "The attacker lets the first part of a message through and hangs up before the rest, close_notify included. In a second try it drops only the last data record and delivers the genuine close_notify.",
			Why:    "close_notify is the only proof that a stream is complete, and it is a sealed record like the rest. A stream that ends without it is reported as truncated (io.ErrUnexpectedEOF), never as a clean end; a close_notify that arrives after a dropped record is out of sequence and fails its tag.",
			Run:    truncate,
		},
		{
			Name:   "transcript-binding",
			Title:  "Edit the ClientHello on the wire",
			Attack: "The attacker, in the middle of the first flight, removes the client's first choice of cipher suite, the way a downgrade attack steers two parties toward something weaker.",
			Why:    "The two ends hash what each saw into the key schedule. They now hold different transcripts, so they derive different keys and neither can read the other's encrypted flight. Even if the keys had matched, the Finished messages are MACs over the transcript.",
			Run:    transcriptBinding,
		},
		{
			Name:   "downgrade",
			Title:  "Force the client down to TLS 1.2",
			Attack: "The attacker answers a TLS 1.3 client as if it were a TLS 1.2 server. In the first try it copies what a real TLS 1.2 server that also speaks 1.3 would do.",
			Why:    "A server that supports TLS 1.3 but negotiates 1.2 ends its random with DOWNGRD, so a client that offered 1.3 knows it was pushed down and refuses. A server without the marker is simply a version the client did not offer.",
			Run:    downgrade,
		},
		{
			Name:   "wrong-name",
			Title:  "A valid certificate for a different site",
			Attack: "The attacker has a genuine certificate, issued by a trusted authority, for evil.test, and uses it to answer a connection meant for localhost.",
			Why:    "A client checks the name it asked for against the certificate's subject alternative names. A certificate proves the name it names and no other.",
			Run:    wrongName,
		},
		{
			Name:   "stolen-certificate",
			Title:  "The real certificate, someone else's key",
			Attack: "Certificates are public. The attacker sends the real server's certificate and signs the handshake with a key of its own.",
			Why:    "CertificateVerify is a signature over the transcript, made with the key of the certificate just sent. The attacker cannot make it, and the client says decrypt_error.",
			Run:    stolenCertificate,
		},
		{
			Name:   "skipped-messages",
			Title:  "Skip handshake messages",
			Attack: "A fake server leaves out its Certificate, its CertificateVerify or its Finished, or sends nothing but a page after the ServerHello. A fake client skips its Finished and sends a request. These are the state-machine mistakes that have let implementations trust an unauthenticated peer.",
			Why:    "Both ends keep a state machine: each message may come only after the one before it, and application data is not accepted until the Finished has been checked. Anything else is unexpected_message.",
			Run:    skippedMessages,
		},
		{
			Name:   "change-cipher-spec",
			Title:  "Inject change_cipher_spec records",
			Attack: "TLS 1.3 keeps one dummy change_cipher_spec for old middleboxes. The attacker slips one into the middle of a handshake message, floods the handshake with them, and adds one after the handshake.",
			Why:    "A dummy is only accepted between whole messages, only before the peer's Finished, and only a few times. Anywhere else it is unexpected_message.",
			Run:    changeCipherSpecs,
		},
		{
			Name:   "record-overflow",
			Title:  "Claim an oversized record",
			Attack: "The attacker sends a record header that says 16641 bytes are coming, one more than a protected record may hold, and nothing else.",
			Why:    "The length is checked when the header arrives, before the body is read, so the receiver spends no memory on it and answers record_overflow.",
			Run:    recordOverflow,
		},
		{
			Name:   "stolen-key",
			Title:  "Steal the server's private key after the fact",
			Attack: "The attacker has recorded a whole conversation and later steals the server's private key.",
			Why:    "Forward secrecy: the session keys came from an ephemeral key exchange, not from the certificate's key, so the recording stays closed. The stolen key is still the server's identity, though, and nothing in TLS stops the attacker from using it to impersonate the server until the certificate expires or is revoked.",
			Run:    stolenKey,
		},
		{
			Name:   "rogue-root",
			Title:  "Add an authority to the client's roots",
			Attack: "The attacker gets its own certificate authority into the client's list of trusted roots, and then answers as localhost with a certificate it signed.",
			Why:    "Nothing. A chain is trusted if it ends at a root the client holds, and TLS cannot tell a root that was put there on purpose from one that was put there by an attacker. This is why roots are protected by the operating system and why pinning exists.",
			Run:    rogueRoot,
		},
	}
}

// Find returns the scenario with the name.
func Find(name string) (Scenario, bool) {
	for _, s := range All() {
		if s.Name == name {
			return s, true
		}
	}
	return Scenario{}, false
}
