(() => {
  'use strict';
  const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  const LABELS = 'ADFGVX';
  const IDS = ['chacha20', 'adfgvx', 'vernam'];
  const encoder = new TextEncoder();
  const decoder = new TextDecoder('utf-8', {fatal:true, ignoreBOM:true});
  const hx = (n, width = 2) => (n >>> 0).toString(16).toUpperCase().padStart(width, '0');
  const hex = bytes => Array.from(bytes, b => hx(b)).join('');
  const lettersIn = text => (text.match(/[A-Za-z]/g) || []).length;
  const wordName = i => 'x' + i.toString(16).toUpperCase();
  const role = i => i < 4 ? 'Constant' : i < 12 ? 'Key' : i === 12 ? 'Counter' : 'Nonce';
  const two = n => String(n).padStart(2, '0');
  function fromHex(value, length, name) {
    const s = value.replace(/\s/g, '');
    if (!/^[\da-f]*$/i.test(s) || s.length % 2) throw Error(`${name} must contain complete hexadecimal bytes.`);
    if (length !== null && s.length !== length * 2) throw Error(`${name} needs exactly ${length * 2} hex digits (${length} bytes).`);
    return Uint8Array.from(s.match(/../g) || [], pair => parseInt(pair, 16));
  }
  function randomBytes(n) {
    if (!globalThis.crypto?.getRandomValues) throw Error('Secure random generation is unavailable. Use HTTPS or localhost.');
    const bytes = new Uint8Array(n);
    for (let i = 0; i < n; i += 65536) globalThis.crypto.getRandomValues(bytes.subarray(i, i + 65536));
    return bytes;
  }
  function randomLetters(n) {
    let key = '';
    while (key.length < n) {
      for (const b of randomBytes(Math.min(65536, Math.ceil((n - key.length) * 1.2) + 8))) {
        if (b < 234) key += ALPHABET[b % 26];
        if (key.length === n) break;
      }
    }
    return key;
  }
  function words(bytes) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    return Array.from({length:bytes.length / 4}, (_, i) => view.getUint32(i * 4, true));
  }
  const rotate = (v, n) => ((v << n) | (v >>> (32 - n))) >>> 0;
  function quarter(s, a, b, c, d) {
    s[a] = (s[a] + s[b]) >>> 0; s[d] = rotate(s[d] ^ s[a], 16);
    s[c] = (s[c] + s[d]) >>> 0; s[b] = rotate(s[b] ^ s[c], 12);
    s[a] = (s[a] + s[b]) >>> 0; s[d] = rotate(s[d] ^ s[a], 8);
    s[c] = (s[c] + s[d]) >>> 0; s[b] = rotate(s[b] ^ s[c], 7);
  }
  function chacha20({mode, text, key, nonce}) {
    const k = words(fromHex(key, 32, 'Key')), n = words(fromHex(nonce, 12, 'Nonce'));
    const input = mode === 'encrypt' ? encoder.encode(text) : fromHex(text, null, 'Ciphertext');
    const output = new Uint8Array(input.length), stages = [];
    let stream;
    // Only block zero is captured for the inspector; subsequent blocks increment the counter.
    for (let block = 0; block < Math.max(1, Math.ceil(input.length / 64)); block++) {
      const initial = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574, ...k, block, ...n];
      const s = Uint32Array.from(initial);
      if (!block) stages.push(initial);
      for (let round = 0; round < 10; round++) {
        for (let i = 0; i < 4; i++) quarter(s, i, 4+i, 8+i, 12+i);
        for (let i = 0; i < 4; i++) quarter(s, i, 4+(i+1)%4, 8+(i+2)%4, 12+(i+3)%4);
        if (!block) stages.push(Array.from(s));
      }
      const bytes = new Uint8Array(64), view = new DataView(bytes.buffer);
      for (let i = 0; i < 16; i++) { s[i] = (s[i] + initial[i]) >>> 0; view.setUint32(i*4, s[i], true); }
      if (!block) { stages.push(Array.from(s), Array.from(s)); stream = bytes; }
      for (let j = 0; j < 64 && block*64+j < input.length; j++) output[block*64+j] = input[block*64+j] ^ bytes[j];
    }
    let result;
    try { result = mode === 'encrypt' ? hex(output) : decoder.decode(output); }
    catch { throw Error('Invalid UTF-8 plaintext. Check the key, nonce and HEX ciphertext.'); }
    return {output:result, stages, stream, input, bytes:output};
  }
  function adfgvx({mode, text, key}) {
    const keyword = Array.from(key.trim());
    if (!keyword.length) throw Error('Enter a transposition keyword.');
    const order = keyword.map((c, i) => ({c:c.toUpperCase(), i})).sort((a,b) => a.c < b.c ? -1 : a.c > b.c ? 1 : a.i-b.i).map(v => v.i);
    const width = keyword.length;
    let plain, coords, output;
    if (mode === 'encrypt') {
      plain = text.replace(/[^a-z0-9]/gi, '').toUpperCase();
      if (!plain.length && text.length) throw Error('ADFGVX needs at least one letter or digit.');
      coords = Array.from(plain, c => { const i = ALPHABET.indexOf(c); return LABELS[Math.floor(i/6)] + LABELS[i%6]; }).join('');
      output = order.map(col => {
        let out = ''; for (let j = col; j < coords.length; j += width) out += coords[j]; return out;
      }).join('');
    } else {
      const cipher = text.replace(/\s/g, '').toUpperCase();
      if (/[^ADFGVX]/.test(cipher) || cipher.length % 2) throw Error('Use an even number of A, D, F, G, V or X symbols.');
      const restored = new Array(cipher.length);
      let cursor = 0;
      // A short final row leaves some columns one symbol shorter. No padding is added.
      for (const col of order) for (let j = col; j < cipher.length; j += width) restored[j] = cipher[cursor++];
      coords = restored.join(''); plain = '';
      for (let i = 0; i < coords.length; i += 2) plain += ALPHABET[LABELS.indexOf(coords[i])*6 + LABELS.indexOf(coords[i+1])];
      output = plain;
    }
    return {output, plain, coords, keyword, order};
  }
  function vernam({mode, text, key}) {
    const count = lettersIn(text);
    if (!/^[A-Za-z]*$/.test(key)) throw Error('The Vernam key may contain only A-Z letters.');
    if (key.length !== count) throw Error(`Use exactly ${count} key letters for this message (${key.length} supplied).`);
    const pad = key.toUpperCase(), trace = [];
    let cursor = 0, output = '';
    for (const char of text) {
      if (!/[A-Za-z]/.test(char)) { output += char; trace.push({char, out:char, pass:true}); continue; }
      const x = char.toUpperCase().charCodeAt(0)-65, k = pad.charCodeAt(cursor++)-65;
      const y = (x + (mode === 'encrypt' ? k : 26-k)) % 26, out = ALPHABET[y];
      trace.push({char:char.toUpperCase(), x, key:ALPHABET[k], k, y, out}); output += out;
    }
    return {output, trace};
  }
  const engines = {chacha20, adfgvx, vernam};
  function selfTest() {
    const check = (ok, name) => { if (!ok) throw Error(`${name} self-check failed.`); };
    const zero = {mode:'encrypt', text:'\0'.repeat(64), key:'00'.repeat(32), nonce:'00'.repeat(12)};
    const block = chacha20(zero);
    check(block.stages[0][12] === 0 && block.output === '76B8E0ADA0F13D90405D6AE55386BD28BDD219B8A08DED1AA836EFCC8B770DC7DA41597C5157488D7724E03FB8D84A376A43B8F41518A11CC387B669B2EE6586', 'ChaCha20 counter zero');
    const long = 'UTF-8: caf\u00e9. '.repeat(16);
    check(chacha20({...zero, mode:'decrypt', text:chacha20({...zero, text:long}).output}).output === long, 'ChaCha20 multiple blocks');
    check(adfgvx({mode:'encrypt', text:'ABZ9', key:'BA'}).output === 'ADDXAAVX', 'Sequential ADFGVX square');
    for (const text of ['A', 'Z9', 'MEETAT0600', ALPHABET]) {
      const a = adfgvx({mode:'encrypt', text, key:'BALLOON'});
      check(adfgvx({mode:'decrypt', text:a.output, key:'BALLOON'}).output === text, 'ADFGVX irregular columns');
    }
    const v = {mode:'encrypt', text:'Hello, 2026!', key:'XMCKL'};
    check(vernam(v).output === 'EQNVZ, 2026!', 'Vernam punctuation');
    check(vernam({...v, mode:'decrypt', text:'EQNVZ, 2026!'}).output === 'HELLO, 2026!', 'Vernam decryption');
    check(vernam({mode:'encrypt', text:'7 - \u03bb!', key:''}).output === '7 - \u03bb!', 'Vernam nonletters');
    for (const key of ['XM', 'XMCKLA', 'XMC1L']) {
      let rejected = false; try { vernam({...v, key}); } catch { rejected = true; } check(rejected, 'Vernam key validation');
    }
    return true;
  }
  if (typeof document === 'undefined') {
    if (typeof module !== 'undefined') {
      module.exports = {...engines, selfTest};
      if (require.main === module) {
        selfTest();
        console.log('ChaCha20, ADFGVX and alphabetic Vernam self-checks passed.');
      }
    }
    return;
  }

  const $ = id => document.getElementById(id);
  const all = selector => Array.from(document.querySelectorAll(selector));
  const node = (name, cls, text) => { const e = document.createElement(name); if (cls) e.className=cls; if (text !== undefined) e.textContent=text; return e; };
  const icon = name => `<svg class="icon" aria-hidden="true"><use href="#i-${name}"></use></svg>`;
  const INFO = {
    chacha20:{name:'ChaCha20', desc:'A 256-bit stream cipher built from addition, rotation, and XOR.', detail:'First block', refs:[
      'Sixteen 32-bit words hold the constants, key, counter and nonce. Ten double rounds and a feed-forward addition produce each 64-byte keystream block.',
      'Raw ChaCha20 does not authenticate messages. Reusing a key and nonce together is unsafe.',
      'Use unique nonces and an audited authenticated-encryption library for real applications. The prefilled values here are teaching examples.',
      'ChaCha20-Poly1305 is used in TLS and WireGuard. This studio demonstrates the raw cipher with a 96-bit nonce and initial counter zero.']},
    adfgvx:{name:'ADFGVX', desc:'A sequential Polybius square followed by keyword-ordered transposition.', detail:'6 \u00d7 6 square', refs:[
      'Fill the square row by row with A-Z, then 0-9. Each character becomes a row and column pair. The keyword orders columns only; it never changes the square.',
      'ADFGVX is a historical field cipher, not a modern confidentiality mechanism.',
      'Use it for exercises, not sensitive data. This implementation omits punctuation, adds no padding and reads equal keyword letters from left to right.',
      'Used in World War I, ADFGVX is now a useful way to study coordinate substitution and columnar transposition.']},
    vernam:{name:'Vernam', desc:'An alphabetic one-time pad with one key letter for every message letter.', detail:'Modulo 26', refs:[
      'Map A-Z to 0-25. Add key values modulo 26 to encrypt; subtract them to decrypt. Output letters are uppercase. All nonletters are copied unchanged.',
      'Predictable or reused keys do not provide one-time-pad secrecy. This letter-only format also leaves punctuation and spacing visible.',
      'Use a secret, independent key exactly as long as the letter count. Generate random letters key uses unbiased sampling from Web Crypto.',
      'This classical alphabetic exercise illustrates the one-time-pad principle. It is distinct from the binary XOR form of Vernam encryption.']}
  };
  const VIVA_POINTS = {
    chacha20: [
      [
        ['Quarter round', 'Four additions, four XORs and rotations by 16, 12, 8 and 7 bits diffuse four 32-bit words.'],
        ['Double round', 'Four column quarter-rounds are followed by four diagonal quarter-rounds; ten double rounds make 20 rounds.'],
        ['Feed-forward', 'Add initial words to mixed words modulo 2^32, serialize little-endian, then XOR with the message.']
      ],
      [
        ['Nonce reuse', 'Reusing a key and nonce repeats the keystream; XORing ciphertexts cancels it.'],
        ['Reduced rounds', 'Attacks on reduced-round variants guide margins but do not break full 20-round ChaCha20.'],
        ['Malleability', 'Without authentication, chosen ciphertext bit flips produce predictable plaintext bit flips.']
      ],
      [
        ['Unique nonces', 'Generate a fresh 96-bit nonce for every message under a key, or manage a counter rigorously.'],
        ['Authenticate', 'Use ChaCha20-Poly1305 and verify the tag before releasing plaintext.'],
        ['Counter limits', 'Never wrap the 32-bit block counter; one key and nonce stream is bounded to 256 GiB.']
      ],
      [
        ['TLS 1.3', 'CHACHA20_POLY1305 is a standardized authenticated cipher suite.'],
        ['WireGuard', 'ChaCha20 provides symmetric encryption within the Noise-based protocol.'],
        ['Audited systems', 'Prefer reviewed implementations in libsodium, OpenSSH, Linux or platform crypto libraries.']
      ]
    ],
    adfgvx: [
      [
        ['Sequential square', 'Fill rows with A-Z then 0-9; labels A, D, F, G, V and X supply row and column coordinates.'],
        ['Fractionation', 'Each letter or digit becomes two coordinate symbols before transposition.'],
        ['Keyword order', 'Sort keyword letters stably, read columns top to bottom, and preserve incomplete final rows without padding.']
      ],
      [
        ['Repeated keywords', 'Messages sharing a keyword and length can be aligned for classical cryptanalysis.'],
        ['Known plaintext', 'Predictable wording exposes coordinate patterns and likely column boundaries.'],
        ['Frequency analysis', 'Substitution frequencies survive transposition and help recover the square and column order.']
      ],
      [
        ['Long keywords', 'Use non-dictionary keywords for exercises; equal letters remain stable left to right.'],
        ['Avoid reuse', 'Do not reuse keywords or predictable message formats in sensitive contexts.'],
        ['Modern replacement', 'Use an authenticated modern cipher for real confidentiality; ADFGVX is historical.']
      ],
      [
        ['World War I', 'Germany used ADFGVX on the Western Front in 1918; Georges Painvin broke it.'],
        ['Morse design', 'A, D, F, G, V and X were chosen for distinct Morse patterns to reduce transcription errors.'],
        ['Education', 'The cipher remains useful for teaching substitution, transposition and cryptanalysis.']
      ]
    ],
    vernam: [
      [
        ['Alphabet mapping', 'Map A-Z to 0-25; output letters are uppercase.'],
        ['Modulo 26', 'Encrypt with (P + K) mod 26 and decrypt with (C - K + 26) mod 26.'],
        ['Exact key length', 'Consume one key letter per A-Z letter; copy other characters unchanged without consuming key.']
      ],
      [
        ['Two-time pad', 'Reusing a key exposes relationships between messages and destroys one-time-pad secrecy.'],
        ['Known plaintext', 'A known letter reveals its corresponding key letter wherever that key is reused.'],
        ['Predictable keys', 'Dictionary, repeated or biased keys are not independent random one-time pads.']
      ],
      [
        ['Secure randomness', 'Generate keys with a cryptographically secure random source and unbiased letter sampling.'],
        ['Single use', 'Use a secret key exactly once, then destroy it on both sides.'],
        ['Authentication', 'Add an independent authentication mechanism; modulo-26 encryption alone does not detect tampering.']
      ],
      [
        ['Vernam and Mauborgne', 'Gilbert Vernam developed the teleprinter combiner; Joseph Mauborgne formalized random single-use pads.'],
        ['Printed pads', 'Historical diplomatic links distributed physical pads by courier.'],
        ['Modern context', 'This alphabetic exercise illustrates OTP principles and differs from binary XOR Vernam implementations.']
      ]
    ]
  };
  const COLUMN_QRS = [[0,4,8,12],[1,5,9,13],[2,6,10,14],[3,7,11,15]];
  const DIAGONAL_QRS = [[0,5,10,15],[1,6,11,12],[2,7,8,13],[3,4,9,14]];
  const ARX_EQUATIONS = [
    'a += b; d ^= a; d <<<= 16',
    'c += d; b ^= c; b <<<= 12',
    'a += b; d ^= a; d <<<= 8',
    'c += d; b ^= c; b <<<= 7'
  ];
  let activeQR = 0, traceStage = -1;
  const samples = {
    chacha20:{text:'Meet me at the northern gate at 0600.', key:'000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F', nonce:'000000000000004A00000000'},
    adfgvx:{text:'RENDEZVOUS AT 0600', key:'CARGO'},
    vernam:{text:'HELLO, 2026!', key:'XMCKL'}
  };
  const drafts = Object.fromEntries(IDS.map(id => [id, {...samples[id], mode:'encrypt', output:null, visited:false}]));
  let id = 'chacha20', live = null, stage = 0, selected = 0, symbol = 'A', readOrder = false;
  let playing = null, fault = '', feedback = 0;
  const draft = () => drafts[id];
  const hashId = () => IDS.includes(location.hash.slice(1).toLowerCase()) ? location.hash.slice(1).toLowerCase() : 'chacha20';
  const announce = message => { $('announcement').textContent=message; };
  function notice(message = '') { $('notice').textContent=message; $('notice').hidden=!message; }
  function missingSecret() {
    const s=draft();
    if (id==='chacha20') {
      if (!s.key.trim()) return 'Enter a 64-digit HEX key or click Generate random.';
      if (!s.nonce.trim()) return 'Enter a 24-digit HEX nonce or click Generate random.';
    }
    if (id==='adfgvx' && !s.key.trim()) return 'Enter a transposition keyword or click Generate random.';
    if (id==='vernam' && !s.key.trim()) return 'Enter one key letter per message letter, or click Generate random.';
    return '';
  }
  function zeroChaCha() {
    return chacha20({mode:'encrypt', text:'', key:'00'.repeat(32), nonce:'00'.repeat(12)});
  }
  function stop() { clearInterval(playing); playing=null; $('play-rounds').setAttribute('aria-pressed','false'); $('play-rounds').innerHTML=icon('play')+'Play'; }
  function showOutput(value) {
    draft().output=value; $('cipher-output').value=value ?? '';
    $('copy-output').disabled=!value; $('use-output').disabled=!value;
  }
  function fields() {
    const s=draft(), encrypt=s.mode==='encrypt', ch=id==='chacha20', v=id==='vernam';
    $('text-label').textContent=encrypt?'Plaintext':'Ciphertext';
    const bytes=encoder.encode(s.text).length, chars=Array.from(s.text).length;
    $('text-counter').textContent=`${chars} char${chars===1?'':'s'} \u00b7 ${bytes} byte${bytes===1?'':'s'}`;
    $('cipher-text').placeholder=encrypt?'Enter a message':ch?'Paste HEX ciphertext':v?'Paste alphabetic ciphertext':'Paste ADFGVX ciphertext';
    $('key-label').textContent=ch?'Key':v?'Letters key':'Keyword';
    $('key-meta').textContent=ch?'256-bit':v?`${lettersIn(s.text)} letters required`:'Column order';
    $('cipher-key').classList.toggle('data',ch); $('key-generate-label').textContent=v?'Generate random letters key':'Generate random';
    $('nonce-field').hidden=!ch; $('output-format').textContent=encrypt?(ch?'HEX':v?'A-Z':'ADFGVX'):'TEXT';
    $('output-label').textContent=encrypt?'Ciphertext output':'Plaintext output';
    all('[data-mode]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.mode===s.mode)));
    $('copy-key').disabled=!s.key; $('copy-nonce').disabled=!s.nonce;
  }
  function matrixWords(source = live) {
    if (!source) return null;
    if (stage===0 || stage>=11) return source.stages[stage];
    if (stage%2===0) return source.stages[stage];
    // Odd stages focus on the column phase; show that exact intermediate state.
    const working=Uint32Array.from(source.stages[stage-1]);
    for (let i=0;i<4;i++) quarter(working,i,4+i,8+i,12+i);
    return Array.from(working);
  }
  function stateMatrix() {
    if (traceStage!==stage) { activeQR=0; traceStage=stage; }
    const columnStage=stage>=1&&stage<=10&&stage%2===1;
    const diagonalStage=stage>=1&&stage<=10&&stage%2===0;
    const qrs=columnStage?COLUMN_QRS:diagonalStage?DIAGONAL_QRS:[];
    if (activeQR>=qrs.length) activeQR=0;
    const source=live||(id==='chacha20'&&!draft().key.trim()&&!draft().nonce.trim()?zeroChaCha():null);
    const currentWords=matrixWords(source), affected=new Set();
    if (source&&qrs.length) qrs[activeQR].forEach(i=>affected.add(i));
    else if (source&&(stage===11||stage===12)) affected.add(selected);

    const body=$('matrix-rows'); body.replaceChildren();
    for (let row=0;row<4;row++) {
      const tr=node('tr'); body.append(tr);
      for (let col=0;col<4;col++) {
        const i=row*4+col, td=node('td');
        const b=node('button',`word${affected.has(i)?' is-affected':''}`); b.type='button';
        b.dataset.word=i; b.dataset.role=role(i); b.disabled=!source; b.setAttribute('aria-pressed',String(selected===i));
        const val=currentWords?hx(currentWords[i],8):'--------';
        b.setAttribute('aria-label',`${wordName(i)}, ${role(i)}, ${val}${affected.has(i)?', highlighted operation cell':''}`);
        b.append(node('span','word-index',wordName(i)),node('span','data',val)); td.append(b); tr.append(td);
      }
    }

    let title='Awaiting valid input', description='Enter valid inputs to inspect the first block.', detail='';
    if (source) {
      if (stage===0) {
        title='Initial state';
        description='The 16 words are loaded before any ARX operation.';
        detail='<div class="trace-formula data">σ (4) || Key (8) || Counter (1) || Nonce (3)</div>';
      } else if (stage<=10) {
        const column=columnStage;
        title=`${column?'Column':'Diagonal'} round ${stage}`;
        description=`Stage ${two(stage)} · ${column?'column':'diagonal'} phase of double round ${stage} of 10.`;
        const buttons=qrs.map((qr,i)=>`<button type="button" class="qr-button${i===activeQR?' is-active':''}" data-qr="${i}" aria-pressed="${i===activeQR}" aria-label="Highlight QR(${qr.join(',')})">QR(${qr.join(',')})</button>`).join('');
        const equations=ARX_EQUATIONS.map(line=>`<code>${line.replace(/</g,'&lt;')}</code>`).join('');
        detail=`<div class="qr-list" role="group" aria-label="Quarter-round cell highlighting">${buttons}</div><div class="arx-equations data">${equations}</div>`;
      } else if (stage===11) {
        title='Feed-forward addition';
        description='Add each initial word to its corresponding mixed word modulo 2^32.';
        detail='<div class="trace-formula data">finalState[i] = workingState[i] + initialState[i] (mod 2^32)</div>';
      } else {
        title='Keystream serialization & XOR';
        description='Serialize every final word little-endian to form the 64-byte block, then XOR it with the input.';
        detail=`<div class="trace-formula data">Ciphertext = Plaintext ⊕ Keystream</div><div class="stream-label">64-byte keystream · little-endian words</div><code class="keystream">${hex(source.stream)}</code>`;
      }
    }
    $('trace-title').textContent=title;
    $('trace-desc').textContent=description;
    $('trace-functions').innerHTML=detail;
    $('trace-name').textContent=`${wordName(selected)} / ${role(selected)}`;
    if (!source) $('trace-value').textContent='';
    else if (stage===11) $('trace-value').textContent=`${hx(source.stages[10][selected],8)} + ${hx(source.stages[0][selected],8)} = ${hx(source.stages[11][selected],8)}`;
    else if (stage===12) {
      const i=Math.min(selected*4,source.input.length-1);
      $('trace-name').textContent=i<0?'Empty message':`Byte ${i}`;
      $('trace-value').textContent=i<0?'No input bytes':`${hx(source.input[i])} XOR ${hx(source.stream[i])} = ${hx(source.bytes[i])}`;
    } else $('trace-value').textContent=hx(currentWords[selected],8);
    $('round-scrubber').value=stage; $('round-scrubber').setAttribute('aria-valuetext',title);
    $('range-shell').style.setProperty('--progress',`${stage/12*100}%`); $('round-output').textContent=`${two(stage)} / 12`;
    $('round-scrubber').disabled=!source; $('play-rounds').disabled=!source; $('previous-round').disabled=!source||stage===0; $('next-round').disabled=!source||stage===12;
  }
  function squareView() {
    const square=$('square'); square.replaceChildren();
    const head=node('thead'), hr=node('tr'); hr.append(node('th')); head.append(hr); square.append(head);
    for (const c of LABELS) { const th=node('th','',c); th.scope='col'; hr.append(th); }
    const body=node('tbody'); square.append(body);
    for (let r=0;r<6;r++) {
      const tr=node('tr'), th=node('th','',LABELS[r]); th.scope='row'; tr.append(th); body.append(tr);
      for (let c=0;c<6;c++) {
        const ch=ALPHABET[r*6+c], td=node('td'), b=node('button','data',ch); b.type='button'; b.dataset.symbol=ch;
        b.setAttribute('aria-label',`${ch}, coordinates ${LABELS[r]}${LABELS[c]}`); b.setAttribute('aria-pressed',String(ch===symbol)); td.append(b); tr.append(td);
      }
    }
    const position=ALPHABET.indexOf(symbol); $('coordinate').textContent=`${symbol} \u2192 ${LABELS[Math.floor(position/6)]}${LABELS[position%6]}`;
    const table=$('transposition'); table.replaceChildren(); $('column-note').textContent='';
    if (!live) { $('column-note').textContent='Enter a valid keyword and message.'; return; }
    const {keyword,order,coords}=live, cols=readOrder?order:keyword.map((_,i)=>i);
    table.style.setProperty('--cols',keyword.length); const thead=node('thead'), row=node('tr'); thead.append(row); table.append(thead);
    cols.forEach(i=>{ const th=node('th','data',keyword[i]); th.scope='col'; row.append(th); });
    const tb=node('tbody'); table.append(tb);
    const rows=Math.ceil(coords.length/keyword.length), shown=Math.min(rows,24);
    for (let r=0;r<shown;r++) { const tr=node('tr'); for (const c of cols) tr.append(node('td','data',coords[r*keyword.length+c]||'\u00b7')); tb.append(tr); }
    $('column-note').textContent=`Read order: ${order.map(i=>i+1).join(' \u2192 ')}${shown<rows?` (first ${shown} of ${rows} rows shown)`:''}`;
    all('[data-order]').forEach(b=>b.setAttribute('aria-pressed',String((b.dataset.order==='read')===readOrder)));
  }
  const visibleCharacter = ch => ch===' '?'Space':ch==='\n'?'LF':ch==='\t'?'Tab':ch;
  const pageSize = () => matchMedia('(max-width:540px)').matches?4:6;
  function letterView() {
    const traces=live?.trace || [], size=pageSize(); selected=Math.min(selected,Math.max(0,traces.length-1));
    const start=Math.floor(selected/size)*size, list=$('letter-rows'); list.replaceChildren();
    traces.slice(start,start+size).forEach((t,j)=> {
      const b=node('button','letter-row'); b.type='button'; b.dataset.pos=start+j; b.setAttribute('aria-pressed',String(start+j===selected));
      [two(start+j+1),visibleCharacter(t.char),t.pass?'\u00b7':t.x,t.pass?'\u00b7':t.key,visibleCharacter(t.out)].forEach(v=>b.append(node('span','',v))); list.append(b);
    });
    $('letter-range').textContent=traces.length?`${start+1}-${Math.min(start+size,traces.length)} of ${traces.length}`:'0 characters';
    $('letter-prev').disabled=!start; $('letter-next').disabled=start+size>=traces.length;
    const t=traces[selected], encrypt=draft().mode==='encrypt';
    $('letter-title').textContent=!t?'Awaiting a message':t.pass?'Preserved character':`Letter ${selected+1}`;
    $('letter-formula').textContent=!t?'':t.pass?visibleCharacter(t.char):`${t.char} ${encrypt?'+':'\u2212'} ${t.key} = ${t.out}`;
    $('letter-equation').textContent=!t?'Enter one key letter for each A-Z letter.':t.pass?'Copied unchanged. No key letter is consumed.':`(${t.x} ${encrypt?'+':'\u2212'} ${t.k}${encrypt?'':' + 26'}) mod 26 = ${t.y}. A = 0, Z = 25.`;
  }
  function visualize() { if(id==='chacha20') stateMatrix(); else if(id==='adfgvx') squareView(); else letterView(); }
  function refresh(publish=false) {
    stop(); notice(); fields();
    try { if(fault) throw Error(fault); live=engines[id](draft()); }
    catch(e) { live=null; notice(missingSecret()||e.message); }
    if (id==='adfgvx') symbol=live?.plain.slice(-1)||'A';
    showOutput(live?(publish?live.output:draft().output):null); $('execute-button').disabled=!!fault; visualize();
  }
  function sync() { const s=draft(); $('cipher-text').value=s.text; $('cipher-key').value=s.key; $('cipher-nonce').value=s.nonce||''; }
  function edit() { draft().output=null; stage=0; selected=0; refresh(); }
  function clearInput() {
    const s=draft();
    s.text=''; s.key=''; s.nonce=''; s.output=null;
    stage=0; selected=0; activeQR=0; traceStage=-1;
    stop(); notice(); sync(); live=null;
    if(id==='adfgvx') { symbol='A'; readOrder=false; }
    fields(); showOutput(null); $('execute-button').disabled=!!fault; visualize();
    announce('All fields cleared.');
  }
  function reference() {
    const grid=$('reference-grid'); grid.replaceChildren();
    ['Algorithm mechanics','Known attacks','Countermeasures','Real-world usage'].forEach((title,i)=>{
      const section=node('section','reference-card');
      const heading=node('div','reference-card-header');
      heading.append(node('span','data',two(i+1)),node('h3','',title));
      const list=node('ul','reference-points');
      VIVA_POINTS[id][i].forEach(([lead,text])=>{
        const item=node('li');
        item.append(node('strong','',lead+'.'),document.createTextNode(' '+text));
        list.append(item);
      });
      section.append(heading,node('p','reference-intro',INFO[id].refs[i]),list);
      grid.append(section);
    });
  }
  function switchCipher(next, push=true) {
    if (!IDS.includes(next)) return; id=next; stage=0; selected=0; readOrder=false;
    if(push && location.hash!=='#'+id) { try { history.pushState(null,'','#'+id); } catch { location.hash=id; } }
    $('cipher-tabs').style.setProperty('--tab',IDS.indexOf(id)); all('[data-cipher]').forEach(b=>{
      const on=b.dataset.cipher===id; b.setAttribute('aria-selected',String(on)); b.tabIndex=on?0:-1;
    });
    all('[data-view]').forEach(v=>{ v.hidden=v.dataset.view!==id; });
    $('studio').setAttribute('aria-labelledby','tab-'+id); $('page-title').textContent=INFO[id].name;
    $('description').textContent=INFO[id].desc; $('state-detail').textContent=INFO[id].detail;
    $('reference-name').textContent=INFO[id].name; document.title=INFO[id].name+' | CIPHER//LAB';
    $('intro-copy').classList.remove('appear'); void $('intro-copy').offsetWidth; $('intro-copy').classList.add('appear');
    reference(); sync(); refresh(!draft().visited); draft().visited=true;
  }
  function mode(next, inverse=false) {
    const s=draft(); if(s.mode===next) return;
    if(s.output!==null) s.text=s.output;
    s.mode=next; s.output=null; stage=0; selected=0;
    sync(); refresh(inverse); if(inverse) announce('Output moved to input. Inverse operation previewed.');
  }
  function completed() {
    $('run-label').textContent='Executed'; announce(`${INFO[id].name} ${draft().mode==='encrypt'?'encryption':'decryption'} complete.`);
    $('cipher-output').classList.remove('just-ran'); void $('cipher-output').offsetWidth; $('cipher-output').classList.add('just-ran');
    clearTimeout(feedback); feedback=setTimeout(()=>{ $('run-label').textContent='Execute engine'; },1100);
  }
  function execute(event) {
    event?.preventDefault();
    if (fault) { notice(fault); return; }
    const hint=missingSecret();
    if (hint) { notice(hint); return; }
    if (!live) {
      try { live=engines[id](draft()); fields(); visualize(); }
      catch(e) { live=null; notice(e.message); visualize(); return; }
    }
    notice(); showOutput(live.output); completed();
  }
  const copyTimers=new WeakMap();
  async function copy(b) {
    const field=$(b.dataset.copy), text=field.value; if(!text) return;
    try { await navigator.clipboard.writeText(text); }
    catch { const prev=document.activeElement; field.focus(); field.select(); let ok=false; try{ok=document.execCommand('copy');}catch{} if(!ok){notice('Text selected. Use your system copy command.');return;} prev?.focus(); }
    clearTimeout(copyTimers.get(b)); const original=b.dataset.original || b.innerHTML; b.dataset.original=original;
    b.innerHTML=icon('check')+(b.id==='copy-output'?'Copied':''); b.classList.add('copied'); b.title='Copied'; announce('Copied to clipboard.');
    copyTimers.set(b,setTimeout(()=>{ b.innerHTML=original; b.classList.remove('copied'); b.title=b.getAttribute('aria-label')||'Copy'; },1200));
  }
  function bind() {
    all('[data-cipher]').forEach((b,i)=>{
      b.onclick=()=>switchCipher(b.dataset.cipher);
      b.onkeydown=e=>{const to={ArrowLeft:(i+2)%3,ArrowRight:(i+1)%3,Home:0,End:2}[e.key]; if(to===undefined)return;e.preventDefault();switchCipher(IDS[to]);$('tab-'+IDS[to]).focus();};
    });
    window.addEventListener('hashchange',()=>{ const next=location.hash.slice(1).toLowerCase(); if(IDS.includes(next)&&id!==next)switchCipher(next,false); });
    all('[data-mode]').forEach(b=>b.onclick=()=>mode(b.dataset.mode));
    for(const [field,key] of [['cipher-text','text'],['cipher-key','key'],['cipher-nonce','nonce']]) $(field).oninput=e=>{draft()[key]=e.target.value;edit();};
    $('clear-input').onclick=clearInput;
    $('generate-key').onclick=()=>{try{draft().key=id==='chacha20'?hex(randomBytes(32)):randomLetters(id==='vernam'?lettersIn(draft().text):8);sync();edit();announce('New key generated.');}catch(e){notice(e.message);}};
    $('generate-nonce').onclick=()=>{try{draft().nonce=hex(randomBytes(12));sync();edit();announce('New nonce generated.');}catch(e){notice(e.message);}};
    all('[data-copy]').forEach(b=>b.onclick=()=>copy(b));
    $('use-output').onclick=()=>{if(draft().output!==null)mode(draft().mode==='encrypt'?'decrypt':'encrypt',true);};
    $('workspace').onsubmit=execute; document.addEventListener('keydown',e=>{if((e.ctrlKey||e.metaKey)&&e.key==='Enter')execute(e);});
    $('round-scrubber').oninput=e=>{stop();stage=Number(e.target.value);stateMatrix();};
    $('previous-round').onclick=()=>{stop();stage=Math.max(0,stage-1);stateMatrix();}; $('next-round').onclick=()=>{stop();stage=Math.min(12,stage+1);stateMatrix();};
    $('play-rounds').onclick=()=>{
      if(playing){stop();return;} if(stage===12)stage=0; stateMatrix();
      $('play-rounds').setAttribute('aria-pressed','true'); $('play-rounds').innerHTML=icon('pause')+'Pause';
      playing=setInterval(()=>{stage++;stateMatrix();if(stage===12)stop();},850);
    };
    $('matrix-rows').onclick=e=>{const b=e.target.closest('[data-word]');if(b){selected=Number(b.dataset.word);stateMatrix();$('matrix-rows').querySelector(`[data-word="${selected}"]`).focus({preventScroll:true});}};
    $('trace-functions').onclick=e=>{const b=e.target.closest('[data-qr]');if(!b)return;activeQR=Number(b.dataset.qr);stateMatrix();$('trace-functions').querySelector(`[data-qr="${activeQR}"]`)?.focus({preventScroll:true});};
    $('square').onclick=e=>{const b=e.target.closest('[data-symbol]');if(b){symbol=b.dataset.symbol;squareView();$('square').querySelector(`[data-symbol="${symbol}"]`).focus({preventScroll:true});}};
    all('[data-order]').forEach(b=>b.onclick=()=>{readOrder=b.dataset.order==='read';squareView();});
    $('letter-rows').onclick=e=>{const b=e.target.closest('[data-pos]');if(b){selected=Number(b.dataset.pos);letterView();$('letter-rows').querySelector(`[data-pos="${selected}"]`).focus({preventScroll:true});}};
    $('letter-prev').onclick=()=>{selected=Math.max(0,(Math.floor(selected/pageSize())-1)*pageSize());letterView();};
    $('letter-next').onclick=()=>{selected=Math.min(live.trace.length-1,(Math.floor(selected/pageSize())+1)*pageSize());letterView();};
    matchMedia('(max-width:540px)').addEventListener?.('change',()=>{if(id==='vernam')letterView();});
    $('reference-toggle').onclick=()=>{const open=$('reference-drawer').hidden;$('reference-drawer').hidden=!open;$('reference-toggle').setAttribute('aria-expanded',String(open));};
    $('load-example').onclick=()=>{Object.assign(draft(),samples[id],{mode:'encrypt',output:null});stage=0;selected=0;sync();refresh(true);$('workspace').scrollIntoView({block:'start',behavior:matchMedia('(prefers-reduced-motion:reduce)').matches?'instant':'smooth'});};
    $('theme-toggle').onclick=()=>{const light=document.documentElement.dataset.theme!=='light';setTheme(light?'light':'dark');try{localStorage.setItem('cipherlab.theme',light?'light':'dark');}catch{}};
  }
  function setTheme(theme) {
    document.documentElement.dataset.theme=theme; $('theme-toggle').setAttribute('aria-label',`Switch to ${theme==='dark'?'light':'dark'} theme`);
    document.querySelector('meta[name="theme-color"]').content=theme==='dark'?'#09090B':'#F8F8F7';
  }
  function init() {
    try{selfTest();}catch(e){fault=e.message;}
    let theme='dark';try{if(localStorage.getItem('cipherlab.theme')==='light')theme='light';}catch{}
    setTheme(theme); $('shortcut').textContent=/Mac|iPhone|iPad/.test(navigator.platform)?'\u2318 \u21b5':'Ctrl \u21b5';
    if(!IDS.includes(location.hash.slice(1)))try{history.replaceState(null,'','#'+hashId());}catch{}
    bind();switchCipher(hashId(),false);
  }
  if($('announcement'))init();else document.addEventListener('DOMContentLoaded',init,{once:true});
})();