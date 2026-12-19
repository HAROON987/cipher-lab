# CIPHER//LAB

**Live Demo:** [https://cipher-lab-rho.vercel.app](https://cipher-lab-rho.vercel.app)

## Project Overview

CIPHER//LAB is an interactive cryptography studio built as an Information Security & Cryptography university project. The web interface is implemented with pure HTML, CSS, and JavaScript — no frameworks, build tools, or backend — alongside original Java cipher implementations in `java-src/`.

The studio supports hands-on encryption and decryption while exposing the internal state of each algorithm. It is intended for classroom demonstrations, laboratory work, and viva preparation, with visualizers and reference notes that connect theoretical concepts to observable cipher behaviour.

## The Three Ciphers

### ChaCha20 — Stream Cipher

ChaCha20 expands a 256-bit key and 96-bit nonce into a pseudorandom keystream. A 16-word state holds four constants, eight key words, a 32-bit block counter (starting at 0), and three nonce words. Twenty rounds — ten column/diagonal double rounds — of addition, rotation, and XOR mix the state. A feed-forward addition combines the mixed state with the initial state, the result is serialized little-endian, and the keystream is XORed with the plaintext. This implementation produces uppercase HEX output.

**Security properties:** ChaCha20 is fast in software and resistant to timing attacks. A key and nonce pair must never be reused, because reuse repeats the keystream and cancels out under XOR. Raw ChaCha20 is unauthenticated and malleable; real systems use ChaCha20-Poly1305, which adds an authentication tag. The 32-bit block counter bounds a single key/nonce stream to 256 GiB.

### ADFGVX — Field Cipher

ADFGVX combines substitution and transposition. A 6×6 Polybius square is filled sequentially with A–Z followed by 0–9, and its rows and columns are labelled with the six symbols A, D, F, G, V, and X. Each plaintext letter or digit is replaced by its two coordinate symbols. The resulting stream is written into a grid and read column by column in the order determined by a keyword; equal keyword letters are ordered stably from left to right, and incomplete final rows are preserved without padding.

**Security properties:** ADFGVX was used by Germany on the Western Front in 1918 and was broken by Georges Painvin through a combination of traffic analysis and cryptanalysis. It is historically important but offers no modern confidentiality: repeated keywords, predictable message formats, frequency analysis, and known plaintext all expose structure. The labels were chosen for their distinct Morse patterns to reduce transcription errors.

### Vernam — One-Time Pad

The Vernam implementation is an alphabetic modulo-26 one-time pad. Letters A–Z map to 0–25. Encryption computes `C = (P + K) mod 26`; decryption computes `P = (C − K + 26) mod 26`. The key must contain exactly one letter for every A–Z letter in the message, and non-letter characters are copied unchanged without consuming key material. Output letters are uppercase.

**Security properties:** The one-time pad provides information-theoretic secrecy only when the key is truly random, as long as the message, kept secret, and used exactly once. Reusing a key creates a two-time pad and leaks relationships between messages; predictable or repeated keys destroy the guarantee. Modulo-26 encryption alone provides no authentication and does not hide punctuation or spacing.

## Key Features

- **Encrypt/Decrypt workspaces** for ChaCha20, ADFGVX, and Vernam, with matching client-side and Java implementations.
- **Interactive ChaCha20 visualizer** — a 4×4 state matrix with a 12-step round scrubber, play/pause controls, quarter-round highlighting, and keystream/XOR inspection.
- **ADFGVX visualizer** — the 6×6 Polybius square with coordinate lookup, plus a columnar transposition grid with keyword read-order toggle.
- **Vernam character trace** — letter-by-letter values, key consumption, and preserved non-letter characters.
- **Viva Reference notes** — concise panels covering algorithm mechanics, known attacks, countermeasures, and real-world usage for each cipher.
- **Usability controls** — secure random key/nonce generation, copy buttons, a one-click Clear action, light/dark themes, and a responsive layout.

## Repository Structure

```
CIPHER//LAB/
├── index.html          # Web interface markup and cipher workspaces
├── style.css           # Interface styling, visualizers, and responsive layout
├── app.js              # Client-side cipher engines, validation, and visualizers
├── README.md
└── java-src/
    ├── chacha20.java   # Original Java ChaCha20 implementation
    ├── ADFGVX.java     # Original Java ADFGVX implementation
    └── VernamCipher.java # Original Java Vernam implementation
```
