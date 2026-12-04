import { spawn, spawnSync } from 'node:child_process';
import { createSocket } from 'node:dgram';
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { arch, homedir, release } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { once } from 'node:events';
import { evaluateHello, quicHello, tcpHello } from './clienthello.mjs';

const timeout = 10000;
const loopback = '127.0.0.1';
const hostname = 'pqc.test';
const transports = ['tcp', 'quic'];
const browsers = [
    { id: 'chrome', name: 'Google Chrome' },
    { id: 'edge', name: 'Microsoft Edge' },
    { id: 'edge-canary', name: 'Microsoft Edge Canary' },
    { id: 'safari', name: 'Safari' },
];

function command(file, args) {
    const result = spawnSync(file, args, { encoding: 'utf8', timeout: 3000 });
    if (result.status !== 0) throw new Error(`${file} failed: ${result.error?.message ?? result.stderr.trim()}`);
    return result.stdout.trim();
}

function readBundle(bundle) {
    const plist = join(bundle, 'Contents', 'Info.plist');
    if (!existsSync(plist)) return null;
    const property = key => command('/usr/libexec/PlistBuddy', ['-c', `Print ${key}`, plist]);
    return {
        version: property('CFBundleShortVersionString'),
        build: property('CFBundleVersion'),
        executable: join(bundle, 'Contents', 'MacOS', property('CFBundleExecutable')),
    };
}

function browserBundle({ name }) {
    if (process.platform !== 'darwin') return null;
    for (const root of ['/Applications', '/System/Applications', join(homedir(), 'Applications')]) {
        const installed = readBundle(join(root, `${name}.app`));
        if (installed) return installed;
    }
    return null;
}

function osInfo() {
    return process.platform === 'darwin' ? {
        name: 'macOS',
        version: command('/usr/bin/sw_vers', ['-productVersion']),
        build: command('/usr/bin/sw_vers', ['-buildVersion']),
        arch: arch(),
    } : { name: process.platform, version: release(), arch: arch() };
}

async function capture(transport, launch, wait = timeout) {
    const tcp = transport === 'tcp';
    const server = tcp ? createServer() : createSocket('udp4');
    let child, timer, lastError, stderr = '';
    const sockets = new Set(), flows = new Map();
    try {
        const result = await new Promise((done, reject) => {
            timer = setTimeout(() => reject(new Error(lastError ?? 'no complete ClientHello observed')), wait);
            server.once('error', reject);
            if (tcp) server.on('connection', socket => {
                if (sockets.size >= 8) { socket.destroy(); return; }
                sockets.add(socket);
                socket.once('close', () => sockets.delete(socket));
                socket.on('error', () => socket.destroy());
                socket.setTimeout(wait, () => socket.destroy());
                const feed = tcpHello();
                socket.on('data', chunk => {
                    try {
                        const hello = feed(chunk);
                        if (hello) done(hello);
                    } catch (error) {
                        lastError = error.message;
                        socket.destroy();
                    }
                });
            });
            else server.on('message', (datagram, peer) => {
                if (datagram.length > 65527 || (peer.address !== loopback && peer.address !== '::ffff:127.0.0.1'))
                    return;
                let feed = flows.get(peer.port);
                if (!feed) {
                    if (flows.size >= 8) return;
                    feed = quicHello();
                    flows.set(peer.port, feed);
                }
                try {
                    const hello = feed(datagram);
                    if (hello) done(hello);
                } catch (error) {
                    lastError = error.message;
                }
            });
            server.once('listening', () => {
                try {
                    child = launch(server.address().port);
                    if (!child) return;
                    child.stderr?.on('data', chunk => { stderr = (stderr + chunk.toString()).slice(-1024); });
                    child.once('error', reject);
                    child.once('close', (code, signal) =>
                        reject(new Error(lastError ?? (stderr.trim() || `client exited before capture (${signal ?? code})`))));
                } catch (error) {
                    reject(error);
                }
            });
            if (tcp) server.listen(0, loopback);
            else server.bind(0, loopback);
        });
        return result;
    } finally {
        clearTimeout(timer);
        for (const socket of sockets) socket.destroy();
        if (tcp) server.close();
        else {
            try { server.close(); }
            catch (error) { if (error.code !== 'ERR_SOCKET_DGRAM_NOT_RUNNING') throw error; }
        }
        if (child?.pid && child.exitCode === null && child.signalCode === null) {
            const exited = once(child, 'close');
            child.kill('SIGTERM');
            const kill = setTimeout(() => child.kill('SIGKILL'), 1500);
            try { await exited; } finally { clearTimeout(kill); }
        }
    }
}

const hex = value => `0x${value.toString(16).padStart(4, '0')}`;

function summarize(row, offer) {
    const evaluation = evaluateHello(offer);
    return {
        ...row, ...evaluation, firstBlocker: evaluation.blockers[0]?.code ?? null,
        offer: {
            legacyVersion: hex(offer.legacyVersion),
            versions: offer.versions.map(hex),
            suites: offer.suites.map(hex),
            groups: offer.groups.map(hex),
            initialShares: offer.keyShares.map(key => ({ group: hex(key.group), bytes: key.bytes })),
            signatures: offer.signatures.map(hex),
            certificateSignatures: offer.certificateSignatures?.map(hex) ?? null,
        },
        chainValidation: 'not-tested', revocation: 'not-tested',
    };
}

async function opensslOffer(transport) {
    const openssl = process.env.OPENSSL || '/opt/homebrew/opt/openssl@3/bin/openssl';
    const version = command(openssl, ['version']).split(' (Library:')[0];
    const hello = await capture(transport, port => spawn(openssl, [
        's_client', '-connect', `${loopback}:${port}`, '-servername', hostname,
        '-ciphersuites', 'TLS_AES_256_GCM_SHA384', '-groups', 'MLKEM1024', '-sigalgs', 'mldsa87',
        ...(transport === 'quic' ? ['-quic', '-alpn', 'h3'] : ['-tls1_3']),
    ], { stdio: ['ignore', 'ignore', 'pipe'] }));
    return summarize({ client: 'OpenSSL control', version, transport, method: 'explicit profile' }, hello);
}

async function chromiumOffer(browser, installed, transport, cnsaPreset = false) {
    const base = resolve('.build');
    mkdirSync(base, { recursive: true });
    const profile = mkdtempSync(join(base, 'browser-probe-'));
    try {
        const offer = await capture(transport, port => {
            const args = [
                '--headless=new', '--disable-gpu', '--disable-background-networking',
                '--disable-component-update', '--disable-sync', '--no-first-run', '--no-default-browser-check',
                '--no-proxy-server', `--user-data-dir=${profile}`, `--host-resolver-rules=MAP ${hostname} ${loopback}`,
            ];
            if (cnsaPreset) args.push('--enable-features=CryptographyComplianceCnsa');
            if (transport === 'quic') args.push('--enable-quic', `--origin-to-force-quic-on=${hostname}:${port}`);
            return spawn(installed.executable, [...args, '--dump-dom', `https://${hostname}:${port}/`], {
                stdio: 'ignore',
            });
        });
        return summarize({
            client: browser.name, version: installed.version, build: installed.build, transport,
            method: (cnsaPreset ? 'isolated Chromium CNSA preset' : 'isolated stock binary') +
                (transport === 'quic' ? '; QUIC forced for this origin' : ''),
        }, offer);
    } finally {
        rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
}

function show(row) {
    const build = row.build && row.build !== row.version ? ` (${row.build})` : '';
    console.log(`${row.client} ${row.version ?? '(not installed)'}${build}  ${row.transport.toUpperCase()}: ${row.status}` +
        (row.offer ? '' : ` — ${row.reason}`));
    if (!row.offer) return;
    const o = row.offer;
    console.log(`  versions=${o.versions.join(',')} suites=${o.suites.join(',')}`);
    console.log(`  groups=${o.groups.join(',')} initial_shares=${o.initialShares.map(k => `${k.group}/${k.bytes}B`).join(',')}`);
    console.log(`  signatures=${o.signatures.join(',')} certificate_signatures=${o.certificateSignatures?.join(',') ?? '(extension absent; inherits signatures)'}`);
    for (const [index, blocker] of row.blockers.entries())
        console.log(`  ${index ? 'also blocked' : 'first blocker'}: ${blocker.reason}`);
}

function writeReport(os, rows, output) {
    mkdirSync(dirname(output), { recursive: true });
    writeFileSync(output, `${JSON.stringify({
        capturedAt: new Date().toISOString(), os, scope: 'ClientHello offers only; no certificate or HTTP validation', rows,
    }, null, 2)}\n`);
}

async function main(args) {
    const browserIds = browsers.map(browser => browser.id).join('|');
    const os = osInfo();
    if (args[0] === '--listen' && transports.includes(args[1]) && args.length === 3) {
        const browser = browsers.find(row => row.id === args[2]);
        if (!browser) throw new Error(`browser must be one of ${browserIds}`);
        const installed = browserBundle(browser);
        if (!installed) throw new Error(`${browser.name} is not installed`);
        const transport = args[1];
        const offer = await capture(transport, port => {
            console.log(`Open https://${loopback}:${port}/ in ${browser.name} within 60 seconds.`);
            if (transport === 'quic') console.log('The browser must already be configured to attempt QUIC for that exact origin.');
            console.log('The capture listener intentionally does not complete the handshake; do not bypass certificate checks.');
        }, 60000);
        const row = summarize({
            client: browser.name, version: installed.version, build: installed.build, transport, method: 'manual navigation',
        }, offer);
        show(row);
        const output = `.build/browser-capabilities-${browser.id}-${transport}.json`;
        writeReport(os, [row], output);
        console.log(`Report: ${output}`);
        return;
    }
    const cnsaPreset = args[0] === '--cnsa-preset' && args.length <= 2;
    if (args.length && !cnsaPreset)
        throw new Error(`usage: browser-probe.mjs [--cnsa-preset [BUNDLE.app] | --listen tcp|quic ${browserIds}]`);
    const custom = cnsaPreset && args.length === 2 ? resolve(args[1]) : null;
    const customBuild = custom ? readBundle(custom) : null;
    if (custom && (!customBuild || !existsSync(customBuild.executable)))
        throw new Error('expected a Chromium application bundle with a native executable');
    const rows = [];
    for (const transport of transports) {
        const row = await opensslOffer(transport);
        rows.push(row);
        if (row.status !== 'eligible') process.exitCode = 1;
    }
    for (const browser of (custom ? [{ id: 'controlled', name: custom.split('/').pop() }] : browsers)) {
        if (cnsaPreset && browser.id === 'safari') continue;
        const installed = customBuild ?? browserBundle(browser);
        for (const transport of transports) {
            if (!installed || browser.id === 'safari') {
                rows.push({
                    client: browser.name, version: installed?.version ?? null, build: installed?.build ?? null,
                    transport, status: 'not-tested',
                    reason: !installed ? 'not installed in a standard application directory' :
                        `native Safari needs manual capture: node scripts/browser-probe.mjs --listen ${transport} safari`,
                });
                continue;
            }
            try {
                rows.push(await chromiumOffer(browser, installed, transport, cnsaPreset));
            } catch (error) {
                rows.push({
                    client: browser.name, version: installed.version, build: installed.build,
                    transport, status: 'probe-error', reason: error.message,
                });
                process.exitCode = 1;
            }
        }
    }
    console.log(`${os.name} ${os.version} ${os.build ?? ''} ${os.arch}`);
    for (const row of rows) show(row);
    const output = custom ? '.build/browser-capabilities-controlled.json' :
        cnsaPreset ? '.build/browser-capabilities-cnsa-preset.json' : '.build/browser-capabilities.json';
    writeReport(os, rows, output);
    console.log(`Report: ${output}`);
}

try {
    await main(process.argv.slice(2));
} catch (error) {
    console.error(`FAIL: ${error.message}`);
    process.exitCode = 1;
}
