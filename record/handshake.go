package record

import (
	"fmt"
	"io"
)

// HandshakeType is the first byte of a handshake message.
type HandshakeType uint8

const (
	ClientHello         HandshakeType = 1
	ServerHello         HandshakeType = 2
	NewSessionTicket    HandshakeType = 4
	EndOfEarlyData      HandshakeType = 5
	EncryptedExtensions HandshakeType = 8
	Certificate         HandshakeType = 11
	CertificateRequest  HandshakeType = 13
	CertificateVerify   HandshakeType = 15
	Finished            HandshakeType = 20
	KeyUpdate           HandshakeType = 24
	MessageHash         HandshakeType = 254
)

// Handshake types TLS 1.2 had and TLS 1.3 removed. A passive observer still
// meets them; a TLS 1.3 endpoint treats them as unexpected.
const (
	ServerKeyExchange HandshakeType = 12
	ServerHelloDone   HandshakeType = 14
	ClientKeyExchange HandshakeType = 16
)

var handshakeNames = map[HandshakeType]string{
	ClientHello:         "ClientHello",
	ServerHello:         "ServerHello",
	NewSessionTicket:    "NewSessionTicket",
	EndOfEarlyData:      "EndOfEarlyData",
	EncryptedExtensions: "EncryptedExtensions",
	Certificate:         "Certificate",
	CertificateRequest:  "CertificateRequest",
	CertificateVerify:   "CertificateVerify",
	Finished:            "Finished",
	KeyUpdate:           "KeyUpdate",
	MessageHash:         "message_hash",
}

var legacyNames = map[HandshakeType]string{
	ServerKeyExchange: "ServerKeyExchange",
	ServerHelloDone:   "ServerHelloDone",
	ClientKeyExchange: "ClientKeyExchange",
}

func (t HandshakeType) String() string {
	if s, ok := handshakeNames[t]; ok {
		return s
	}
	if s, ok := legacyNames[t]; ok {
		return s
	}
	return fmt.Sprintf("handshake_type(%d)", uint8(t))
}

// Legacy reports whether t is a TLS 1.2 type that TLS 1.3 removed.
func (t HandshakeType) Legacy() bool {
	_, ok := legacyNames[t]
	return ok
}

// Known reports whether t is a handshake type TLS 1.3 defines.
func (t HandshakeType) Known() bool {
	_, ok := handshakeNames[t]
	return ok
}

// MessageHeaderLen is the handshake message header: type (1 byte) and a
// 3-byte body length.
const MessageHeaderLen = 4

// maxBody is the largest body the 3-byte length can describe.
const maxBody = 1<<24 - 1

// Message is one handshake message. Raw is the header and body together,
// exactly as sent; the transcript hash is computed over Raw.
type Message struct {
	Type HandshakeType
	Body []byte
	Raw  []byte
}

// Marshal returns the message's header and body. It does not check the body
// length; the writers do.
func (m Message) Marshal() []byte {
	b := make([]byte, MessageHeaderLen+len(m.Body))
	b[0] = byte(m.Type)
	b[1], b[2], b[3] = byte(len(m.Body)>>16), byte(len(m.Body)>>8), byte(len(m.Body))
	copy(b[MessageHeaderLen:], m.Body)
	return b
}

// SplitMessages cuts every complete message off the front of b and returns
// what is left, which is empty or a partial message. The messages do not
// alias b.
func SplitMessages(b []byte) (msgs []Message, rest []byte) {
	for len(b) >= MessageHeaderLen {
		n := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
		if len(b) < MessageHeaderLen+n {
			break
		}
		raw := append([]byte(nil), b[:MessageHeaderLen+n]...)
		msgs = append(msgs, Message{Type: HandshakeType(raw[0]), Body: raw[MessageHeaderLen:], Raw: raw})
		b = b[MessageHeaderLen+n:]
	}
	return msgs, b
}

// DefaultMaxMessage caps a handshake message body. A Certificate message
// with a long chain is a few kilobytes; nothing legitimate comes near this.
const DefaultMaxMessage = 64 << 10

// MessageReader turns handshake records into handshake messages. A message
// may span several records, and a record may hold several messages, so it
// keeps a buffer; the buffer never grows past MaxMessage plus one record,
// because a message's length is checked as soon as its header arrives.
type MessageReader struct {
	rd  RecordReader
	buf []byte

	// MaxMessage is the largest message body accepted.
	MaxMessage int

	// AllowCompatCCS makes the reader drop a one-byte change_cipher_spec
	// record. TLS 1.3 peers send one for middlebox compatibility, between
	// the first ClientHello and the peer's Finished. Turn it off once the
	// peer's Finished is read.
	AllowCompatCCS bool

	ccs int // dummy change_cipher_spec records dropped so far
}

func NewMessageReader(rd RecordReader) *MessageReader {
	return &MessageReader{rd: rd, MaxMessage: DefaultMaxMessage}
}

// Buffered is the number of bytes of an unfinished message held back.
func (m *MessageReader) Buffered() int { return len(m.buf) }

// AtBoundary is nil when no partial message is buffered. A message may not
// straddle a change of keys, so call it before switching to new keys; a peer
// that splits one there gets unexpected_message.
func (m *MessageReader) AtBoundary() error {
	if len(m.buf) != 0 {
		return &Error{UnexpectedMessage, "handshake message spans a key change"}
	}
	return nil
}

// Next returns the next handshake message, reading records as needed. An
// alert from the peer comes back as *AlertError. Any other record type
// during the handshake, an empty handshake record, or an oversized message
// is a *Error.
func (m *MessageReader) Next() (Message, error) {
	for {
		msg, ok, err := m.take()
		if err != nil || ok {
			return msg, err
		}
		rec, err := m.rd.Read()
		if err != nil {
			if err == io.EOF && len(m.buf) > 0 {
				err = io.ErrUnexpectedEOF
			}
			return Message{}, err
		}
		switch rec.Type {
		case Handshake:
			if len(rec.Fragment) == 0 {
				return Message{}, &Error{UnexpectedMessage, "empty handshake record"}
			}
			m.buf = append(m.buf, rec.Fragment...)
		case Alert:
			a, err := ParseAlert(rec.Fragment)
			if err != nil {
				return Message{}, err
			}
			return Message{}, a
		case ChangeCipherSpec:
			if !m.AllowCompatCCS || len(m.buf) != 0 || len(rec.Fragment) != 1 || rec.Fragment[0] != 1 {
				return Message{}, &Error{UnexpectedMessage, "unexpected change_cipher_spec"}
			}
			if m.ccs++; m.ccs > MaxCompatCCS {
				return Message{}, &Error{UnexpectedMessage, "too many change_cipher_spec records"}
			}
		default:
			return Message{}, &Error{UnexpectedMessage, fmt.Sprintf("%s record during the handshake", rec.Type)}
		}
	}
}

func (m *MessageReader) take() (Message, bool, error) {
	if len(m.buf) < MessageHeaderLen {
		return Message{}, false, nil
	}
	n := int(m.buf[1])<<16 | int(m.buf[2])<<8 | int(m.buf[3])
	if n > m.MaxMessage {
		return Message{}, false, &Error{IllegalParameter, fmt.Sprintf("handshake message of %d bytes exceeds the limit of %d", n, m.MaxMessage)}
	}
	total := MessageHeaderLen + n
	if len(m.buf) < total {
		return Message{}, false, nil
	}
	raw := append([]byte(nil), m.buf[:total]...)
	m.buf = append(m.buf[:0], m.buf[total:]...)
	return Message{Type: HandshakeType(raw[0]), Body: raw[MessageHeaderLen:], Raw: raw}, true, nil
}

// MessageWriter writes handshake messages as handshake records.
type MessageWriter struct {
	wr *Writer
}

func NewMessageWriter(wr *Writer) *MessageWriter { return &MessageWriter{wr: wr} }

// Write sends the messages back to back. They share records where they fit,
// the way a server sends several messages in one flight, and a message
// longer than a record is split across records.
func (m *MessageWriter) Write(msgs ...Message) error {
	var flight []byte
	for _, msg := range msgs {
		if len(msg.Body) > maxBody {
			return fmt.Errorf("record: %s body of %d bytes does not fit a 3-byte length", msg.Type, len(msg.Body))
		}
		flight = append(flight, msg.Marshal()...)
	}
	_, err := m.wr.Write(Handshake, flight)
	return err
}
