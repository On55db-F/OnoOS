// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Interoperability peer for tools/tls-test.sh: Node.js built with OpenSSL
// 3.5 or later, which speaks X25519MLKEM768 and ML-DSA-65 (signature 0x0905).
//   node nodetls.js server PORT CERT.der KEY.pk8   one connection, echoes one line
//   node nodetls.js client PORT PIN.spki           pins the server's key, sends a line
// Both allow X25519MLKEM768 only and ML-DSA-65 signatures only.
'use strict';
const tls = require('tls');
const crypto = require('crypto');
const fs = require('fs');

const [mode, port, a, b] = process.argv.slice(2);
const pem = (der, label) =>
    `-----BEGIN ${label}-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END ${label}-----\n`;
const common = { minVersion: 'TLSv1.3', ecdhCurve: 'X25519MLKEM768', sigalgs: 'mldsa65' };
const fail = (what, e) => { console.log(`nodetls: ${what}: ${e && e.message ? e.message : e}`); process.exit(1); };

if (mode === 'server') {
    const key = pem(fs.readFileSync(b), 'PRIVATE KEY');
    const server = tls.createServer({ ...common, cert: pem(fs.readFileSync(a), 'CERTIFICATE'), key }, (s) => {
        let line = '';
        s.on('data', (d) => {
            line += d.toString();
            if (line.endsWith('\n')) {
                console.log(`nodetls: server: ${s.getProtocol()}, ${s.getCipher().name}, group X25519MLKEM768 (the only one allowed); got ${JSON.stringify(line)}`);
                s.end(`echo ${line.length}: ${line}`);
                server.close();
            }
        });
        s.on('error', (e) => fail('server', e));
    });
    server.on('tlsClientError', (e) => fail('handshake failed', e));
    server.listen(Number(port), '127.0.0.1', () => console.log('nodetls: listening'));
} else if (mode === 'client') {
    const pin = fs.readFileSync(a);
    const connect = (tries) => {
        const s = tls.connect({ ...common, port: Number(port), host: '127.0.0.1', servername: 'onoos.test',
                                rejectUnauthorized: false }, () => {
            const spki = new crypto.X509Certificate(s.getPeerCertificate(true).raw).publicKey
                .export({ type: 'spki', format: 'der' });
            if (!spki.equals(pin))
                fail('server key not pinned', '');
            const info = `${s.getProtocol()}, ${s.getCipher().name}, group X25519MLKEM768 (the only one allowed)`;
            s.write('hello from OpenSSL 3.5\n');
            let reply = '';
            s.on('data', (d) => {
                reply += d.toString();
                if (reply.endsWith('\n')) {
                    console.log(`nodetls: client: ${info}; got ${JSON.stringify(reply)}`);
                    s.end();
                }
            });
        });
        s.on('error', (e) => {
            if (e.code === 'ECONNREFUSED' && tries > 0)
                setTimeout(() => connect(tries - 1), 100);
            else
                fail('client', e);
        });
    };
    connect(50);
} else {
    fail('usage', 'nodetls.js server PORT CERT KEY | client PORT PIN');
}
