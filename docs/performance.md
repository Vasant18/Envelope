# Performance numbers

All numbers are from one machine (an Apple M2, 8 cores, Go 1.27, macOS) and are
there to compare things with each other, not to be quoted. They are repeatable
with the commands in section 5; a run of the same command differs by a few percent,
and the system-wide ones by more.

Two kinds of work, with different costs:

- a **handshake** is public-key cryptography: key exchange, a signature, a signature
  check, the key schedule. It costs hundreds of microseconds and happens once per
  connection;
- the **record layer** is symmetric: AES-GCM or ChaCha20-Poly1305 over every byte,
  at gigabytes per second, for as long as the connection lasts.

## 1. Handshakes

One client and one server handshake in the same process over an in-memory
connection, on one core (`-cpu 1`, so the time is the work and not goroutines waking
each other). The median of three runs; both ends are counted, since both run in the
process.

| Certificate, key exchange | Envelope | crypto/tls |
|---|---|---|
| ECDSA P-256, X25519 | 546 µs | 555 µs |
| ECDSA P-256, X25519MLKEM768 | 789 µs | 791 µs |
| Ed25519, X25519 | 506 µs | 512 µs |
| Ed25519, X25519MLKEM768 | 751 µs | 750 µs |
| RSA-2048, X25519 | 1.94 ms | 2.00 ms |
| RSA-2048, X25519MLKEM768 | 2.18 ms | 2.24 ms |
| ECDSA P-256, X25519, **resumed** | 415 µs | 421 µs |

Envelope and the standard library are level, and they should be: the heavy
operations are the standard library's in both (X25519, P-256, RSA, ML-KEM, SHA-2),
and what Envelope adds around them is a few hundred allocations of small things.

Where the 546 µs go (a CPU profile of the first row, `go tool pprof`):

| | share |
|---|---|
| four X25519 scalar multiplications (a key pair and a shared secret on each side) | about 24 % |
| two ECDSA verifications (the certificate's signature, then CertificateVerify) | about 19 % |
| one ECDSA signature, the key schedule's HMAC and SHA-256, allocation | a few percent each |
| the rest: scheduling in the benchmark's memory pipe, parsing | the remainder |

Nothing in Envelope's own code appears among the top costs. Three things follow:

- **The hybrid costs about 240 µs.** ML-KEM-768 key generation, encapsulation and
  decapsulation add nearly half as much again as the whole X25519 handshake. It
  buys protection against recorded traffic ([post-quantum](post-quantum.md)).
- **A resumed handshake is 24 % cheaper in CPU**: no certificate chain to check, no
  signature made or verified. The key exchange still runs, which is what keeps forward
  secrecy ([resumption](resumption.md)); the saving in bytes (66 to 76 percent against
  real sites) is larger than the saving in CPU.
- **RSA is the expensive certificate**: the handshake takes about 1.4 ms more than
  with ECDSA or Ed25519, nearly all of it the server's 2048-bit private-key operation,
  which is why a busy server prefers an ECDSA certificate.

The key schedule is the one place where Envelope's own code shows up in the
allocation profile: every `HKDF-Expand-Label` builds a new HMAC, about a third of
the objects allocated in a handshake. It is a few microseconds and was left alone.

## 2. Bulk data: the record layer

One connection over memory, sending 16 KiB writes: the batch of records is written
and then read in one goroutine, so the time is the record layer and the cipher.

Before and after the work of this part, for AES-128-GCM:

| | MB/s | per 16 KiB record | allocations |
|---|---|---|---|
| write, before | 2210 | 7415 ns, 55 317 bytes | 5 |
| write, **after** | **3380** | 4830 ns | **0** |
| read, before | 2405 | 6812 ns, 36 901 bytes | 5 |
| read, **after** | **3530** | 4650 ns | **0** |
| crypto/tls, write | 3385 | 4840 ns | 0 |
| crypto/tls, read | 3400 | 4800 ns | 0 |

and for the cipher suites (write; the read is within a few percent):

| Suite | MB/s |
|---|---|
| TLS_AES_128_GCM_SHA256 | 3380 |
| TLS_AES_256_GCM_SHA384 | 2900 |
| TLS_CHACHA20_POLY1305_SHA256, before | 177 |
| TLS_CHACHA20_POLY1305_SHA256, **after** | **288** |

AES-GCM is the standard library's assembly, so the record layer around it is what
was measured, and it is now level with `crypto/tls`. ChaCha20-Poly1305 is written
out in this repository, in plain Go, with no assembly and no vector instructions; it
is the slowest part of the whole stack, and slower than the standard library's
internal one, which this repository cannot call.

### What was found, and fixed

1. **Five allocations and 55 KB for every 16 KB record.** Sealing copied the content
   into a new `inner` slice, the AEAD allocated the ciphertext, `Marshal` copied the
   result into a third slice for the wire; reading allocated a fragment and then the
   plaintext. Now `SealAppend` writes the header, the content and the tag into one
   buffer the writer keeps and encrypts it where it lies; `OpenInPlace` decrypts into
   the fragment it was given; and a connection's reader keeps one buffer and reuses
   it, which is safe there because a connection copies or consumes a record before it
   reads the next (`Reader.Reuse` is off by default, so code that holds on to records,
   such as the tests and the attack lab, is not affected).
2. **A 12-byte nonce and a 5-byte header that escaped.** After the first fix there
   was still one small allocation per record. `go build -gcflags=-m` says why:
   `moved to heap: nonce`. An array whose slice is passed to a method of an interface
   (`cipher.AEAD.Seal`) escapes, because the compiler cannot see what the method does
   with it. The protector now keeps the scratch arrays itself, so they live as long as
   the protector and are not allocated again.
3. **`errors.As` on every read.** `isTimeout(err)` ran `errors.As` on the result of
   each record read, and `errors.As` allocates even when `err` is nil. One line.
4. **ChaCha20's state in an array.** The block function kept the 16 words in an
   array that the compiler wrote back after each quarter round. With 16 local
   variables they stay in registers, and the data is XORed a word at a time instead of
   a byte: 234 to 393 MB/s for the cipher alone.
5. **Poly1305 in three 64-bit limbs.** The five-limb, 26-bit version needed 25
   multiplications per block; with 44-bit limbs and `bits.Mul64` it needs nine:
   967 to 1298 MB/s. It is checked against the old version on 300 000 random
   messages, besides the RFC's vectors, OpenSSL and a big-integer reference. Its state
   moved from the heap to the stack (80 bytes per record).

An AES-GCM connection now allocates nothing per record, and tests keep it that way
(`TestRecordProtectionDoesNotAllocate`).

What was not done: reading ahead into a buffer, to take several records from one
system call. With 16 KiB records over a real socket it saves one call in two at best,
which is small next to the cost of encrypting 16 KiB, and it complicates the reader
that has to survive a deadline in the middle of a record.

## 3. Against a real network stack

`scripts/bench.sh` starts `envelope serve`, a `crypto/tls` server
(`internal/gotlsserver`) and OpenSSL's `s_server` with the same certificate, loads
each with four OpenSSL `s_time` clients for new handshakes, and downloads 250 MB on
four connections at once with `envelope get` as the client in all three cases. Three
runs:

| | new handshakes per second | download, MB/s in all |
|---|---|---|
| envelope serve | 6100 – 7200 | 1880 – 1920 |
| crypto/tls | 5500 – 7100 | 1870 – 1970 |
| openssl s_server | about 3100 (one connection at a time) | 670 – 690 |

Envelope and `crypto/tls` are inside each other's noise, as the two sections above
predict. `s_server` is a test tool that handles one connection at a time, so its
numbers say little about OpenSSL itself. The clients load the same machine, and the
downloads are bounded by the loopback and by the client more than by any server.

## 4. What this does not show

- **Latency.** A handshake is one round trip whatever the code; at 25 ms to a real
  site the 0.5 ms of CPU disappears. What a resumed handshake saves on the wire is
  bytes, not round trips.
- **Many connections.** One goroutine per connection and the standard library's
  scheduler; no measurement of what happens at tens of thousands of connections, of
  memory per connection (a connection holds a few kilobytes of buffers, and the
  reader's buffer is up to 16 KiB), or of garbage collection under load.
- **Other machines.** On a CPU without AES instructions the standard library's AES-GCM
  is slower and the ChaCha20 suite is the better choice; there the plain-Go ChaCha20
  here would be used where `crypto/tls` has assembly.

## 5. Running it

```
go test ./tls13 -run xxx -bench Handshake -cpu 1 -count 3      # section 1, with a cpu-ns/op column
go test ./tls13 -run xxx -bench Throughput -count 3            # section 2
go test ./chacha20poly1305 -run xxx -bench .                   # the cipher and the authenticator
go test ./tls13 -run xxx -bench 'FullHandshake/ours/ecdsa-p256/x25519' -cpuprofile cpu.out && go tool pprof -top tls13.test cpu.out
go build -gcflags=-m ./record 2>&1 | grep 'moved to heap'      # what escapes
scripts/bench.sh                                               # section 3
```
