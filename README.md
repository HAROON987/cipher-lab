# CIPHER//LAB

An interactive cryptography workbench for exploring three ciphers entirely in the browser:

- **ChaCha20** — 256-bit stream cipher with a 96-bit nonce and block counter starting at 0, producing uppercase HEX output.
- **ADFGVX** — sequential 6×6 A–Z/0–9 Polybius square followed by keyword-ordered columnar transposition.
- **Vernam** — alphabetic modulo-26 one-time pad that consumes exactly one key letter per A–Z letter.

Each engine includes live encryption/decryption, a step-by-step state visualizer, secure random key generation, copy controls, and a viva/reference panel. Everything runs client-side; there are no API calls or backend requirements.

## Project structure

```
cipher-lab/
├── index.html                 # Web interface (static entry point)
├── style.css                  # Interface styles
├── app.js                     # Client-side cipher engines and visualizers
├── java-src/
│   ├── chacha20.java          # Java ChaCha20 CLI
│   ├── ADFGVX.java            # Java ADFGVX CLI
│   └── VernamCipher.java      # Java Vernam CLI
├── .gitignore
└── README.md
```

## Run the web interface

No build step or dependencies are required. Open `index.html` directly, or serve the folder locally:

```bash
# Python
python -m http.server 8000

# or Node.js
npx serve .
```

Then visit <http://localhost:8000>.

## Run the Java CLI files

The Java sources are standalone, interactive console programs. Compile and run them from `java-src/` (Java 8 or newer):

```bash
cd java-src

javac chacha20.java
java chacha20

javac ADFGVX.java
java ADFGVX

javac VernamCipher.java
java VernamCipher
```

Class names are case-sensitive: `chacha20` is lowercase, while `ADFGVX` and `VernamCipher` are capitalized. Compiled `*.class` files are ignored by Git.

## Verify the cipher engines

Run the built-in self-checks with Node.js:

```bash
node app.js
```

This validates the ChaCha20 zero-counter test vector, multi-block round-tripping, ADFGVX column handling, and Vernam key/length rules. The JavaScript engines produce the same results as the Java implementations for the shared test vectors.

## Deploy to Vercel

1. Push the repository to GitHub.
2. In Vercel, choose **Add New → Project** and import the repository.
3. Use the **Other** framework preset with:
   - **Build Command:** leave empty
   - **Output Directory:** leave as the repository root
4. Deploy.

Alternatively, deploy from the command line:

```bash
npx vercel --prod
```

Because `index.html`, `style.css`, and `app.js` live in the root, Vercel serves the site as-is with zero build configuration.

## Security note

CIPHER//LAB is an educational tool. Raw ChaCha20 does not authenticate messages, ADFGVX is a historical field cipher, and the alphabetic Vernam implementation is a teaching exercise. Do not use these implementations for protecting sensitive data; use audited, authenticated cryptography libraries in production.
