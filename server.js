/*
 * fc27-mock-server
 *
 * Servidor "logger total": acepta TLS en el puerto 443 con tu certificado
 * autofirmado, y registra TODO lo que llegue (handshake, headers, cuerpo),
 * tanto si habla HTTP/1.1 como HTTP/2 (ALPN). No intenta aun implementar
 * el protocolo Blaze/EADP real: el objetivo de esta primera version es
 * VER exactamente que hace el cliente, para saber si:
 *
 *   (a) el handshake TLS ni siquiera se completa (cert rechazado -> confirma
 *       que hace falta el bypass/patch antes de seguir), o
 *   (b) el handshake SI se completa y el juego manda una peticion real
 *       (entonces vemos el path/headers/body y seguimos desde ahi).
 *
 * Uso:
 *   1) ./generate-cert.sh
 *   2) node server.js
 *   3) En tu dns.mitm, apunta los hosts de la lista a la IP LAN de este PC.
 *   4) Abre el juego, entra online, y mira esta consola + mock-server.log
 */

const https = require('https');
const http2 = require('http2');
const tls = require('tls');
const net = require('net');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 443;
// El juego, ademas de la conexion HTTPS en 443 (spring25.client.blazeredirector),
// abre en paralelo OTRA conexion TLS directa a gosca25.blazeredirector.ea.com en
// este puerto -- es el "redirector" real del SDK Blaze de EA, con su propio
// protocolo binario (no HTTP). Hasta que no respondamos ahi tambien, el juego
// nunca completa el intento de conexion global (aunque el otro socket vaya bien).
const BLAZE_REDIRECTOR_PORT = process.env.BLAZE_REDIRECTOR_PORT || 44325;
const LOG_FILE = path.join(__dirname, 'mock-server.log');

function log(line) {
  const ts = new Date().toISOString();
  const out = `[${ts}] ${line}\n`;
  process.stdout.write(out);
  fs.appendFileSync(LOG_FILE, out);
}

const keyPath = path.join(__dirname, 'key.pem');
const certPath = path.join(__dirname, 'cert.pem');
const rootCaPath = path.join(__dirname, 'root-ca.pem');

if (!fs.existsSync(keyPath) || !fs.existsSync(certPath)) {
  console.error('Falta key.pem/cert.pem. Ejecuta ./generate-cert.sh primero.');
  process.exit(1);
}

// Probamos antes mandando la cadena completa (leaf + CA), pero comparando
// byte a byte contra una conexion real a EA (gosredirector, mismo TLS 1.2 /
// mismo cipher) el servidor real manda UN SOLO certificado (solo el leaf,
// 1411 bytes) -- nunca la CA. Volvemos a mandar solo el leaf para igualar
// exactamente esa estructura.
const fullChain = fs.readFileSync(certPath);

const tlsOptions = {
  key: fs.readFileSync(keyPath),
  cert: fullChain,
  // El servidor REAL de EA para este mismo servicio (gosredirector, visto
  // en una captura yendo directo a 159.153.51.20, sin pasar por nuestro
  // DNS-MITM) negocia TLS 1.2 (cipher 0x003d, TLS_RSA_WITH_AES_256_CBC_SHA256)
  // y completa el handshake entero sin problema, aunque el cliente OFRECE
  // TLS 1.3 en su ClientHello (supported_versions: 0x0304,0x0303 en ambos
  // casos). Nuestro servidor, en cambio, negociaba TLS 1.3 (preferencia por
  // defecto de Node) y el cliente jamas completaba su propio Finished
  // (socket hang up). Forzamos 1.2 para igualar exactamente el
  // comportamiento del servidor real.
  minVersion: 'TLSv1.2',
  maxVersion: 'TLSv1.2',
  ciphers: 'AES256-SHA256:ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA256:HIGH:!aNULL',
  // Ofrecemos tanto h2 como http/1.1 en ALPN para ver cual pide el cliente
  ALPNProtocols: ['h2', 'http/1.1'],
  // SNICallback se dispara apenas llega el ClientHello, ANTES de que se
  // complete (o falle) el resto del handshake -- asi vemos el hostname
  // (SNI) pedido incluso cuando el cliente corta la conexion despues
  // (p.ej. "socket hang up" sin llegar nunca a 'secureConnection').
  SNICallback: function (servername, cb) {
    const remote = this && this.remoteAddress ? `${this.remoteAddress}:${this.remotePort}` : '(desconocido)';
    log(`[SNI] ClientHello recibido desde ${remote} -- SNI="${servername || '(sin SNI)'}"`);
    cb(null);
  },
};

// --- Servidor HTTP/2 (con fallback a HTTP/1.1 via ALPN) ---
const server = http2.createSecureServer({ ...tlsOptions, allowHTTP1: true });

// Vuelca las claves de sesion TLS en formato NSS Key Log (el mismo que usa
// Chrome/Firefox con $SSLKEYLOGFILE). Configurando este mismo archivo en
// Wireshark (Edit > Preferences > Protocols > TLS > (Pre)-Master-Secret log
// filename) se puede descifrar la captura completa, incluido TLS 1.3.
const keylogPath = path.join(__dirname, 'tls-keys.log');
const keylogStream = fs.createWriteStream(keylogPath, { flags: 'a' });
server.on('keylog', (line) => {
  keylogStream.write(line);
});
log(`Keylog TLS (para Wireshark) en: ${keylogPath}`);

server.on('secureConnection', (tlsSocket) => {
  log(`[TLS] conexion TLS establecida desde ${tlsSocket.remoteAddress}:${tlsSocket.remotePort} ` +
      `SNI=${tlsSocket.servername || '(ninguno)'} ALPN=${tlsSocket.alpnProtocol || '(ninguno)'}`);
});

server.on('tlsClientError', (err, tlsSocket) => {
  log(`[TLS-ERROR] handshake fallido desde ${tlsSocket && tlsSocket.remoteAddress}: ${err.message}`);
});

// La API de compatibilidad de Node normaliza HTTP/1.1 y HTTP/2 en un solo
// evento 'request' (req/res clasicos). No usamos 'stream' a la vez: dispararia
// la respuesta dos veces para conexiones h2.
// Direccion del servidor Blaze (Fire2) que le decimos al cliente que use.
// Apuntamos a un host que el dns.mitm ya redirige a esta misma PC, en un
// puerto TLS nuestro. gosca25 ya resuelve a esta PC.
const BLAZE_HOST = process.env.BLAZE_HOST || 'gosca25.blazeredirector.ea.com';
const BLAZE_PORT = parseInt(process.env.BLAZE_SRV_PORT || '44325', 10);
// ip como uint32 (big-endian) de la PC en la LAN del Switch (gateway).
function ipToU32(ip) {
  const p = ip.split('.').map(Number);
  return ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0;
}
const BLAZE_IP_U32 = ipToU32(process.env.BLAZE_IP || '192.168.137.1');

// Respuesta XML2 del redirector: ServerInstanceInfo con la direccion del
// servidor Blaze. member="2" = variante HostNameAddress (hostname+ip+port).
// Formato Blaze TDF->xml2 (nombres de miembro en minuscula, como en el
// request que manda el cliente). Iteraremos segun lo que el cliente parsee.
// Nombres de elemento validados contra el binario (elemento = nombre de tipo/
// miembro TDF en minuscula): address, hostname, ip, port, value SI existen;
// defaultdnsaddress y serverinstanceid NO -> los quitamos (un elemento
// desconocido puede hacer fallar el decoder xml2).
function serverInstanceXml() {
  return '<?xml version="1.0" encoding="UTF-8"?>\n' +
    '<serverinstanceinfo>\n' +
    `  <address member="${process.env.BLAZE_ADDR_MEMBER || '0'}">\n` +
    '    <valu>\n' +
    `      <hostname>${BLAZE_HOST}</hostname>\n` +
    `      <ip>${BLAZE_IP_U32}</ip>\n` +
    `      <port>${BLAZE_PORT}</port>\n` +
    '    </valu>\n' +
    '  </address>\n' +
    '</serverinstanceinfo>\n';
}

function redirectorEnvXml() {
  return '<?xml version="1.0" encoding="UTF-8"?>\n' +
    '<getredirectorenvresponse>\n' +
    '  <environment>prod</environment>\n' +
    '</getredirectorenvresponse>\n';
}

// ===================== Identidad Nintendo (dauth/aauth/dcert/acert/dragons/baas) =====================
// Portado byte-por-byte de nx-dauth (Nextendo): cadena de auth device/app AUTO-FIRMADA. Los tokens
// son JWT RS256 cuyo `jku` apunta a /keys de ESTE server -> la consola valida con NUESTRA clave
// publica, nunca una clave de Nintendo. La cripto de dispositivo (mac/challenge) se IGNORA.
// Requiere disable_ca_verification en la consola para que confie en nuestro cert.
const NX = (() => {
  const b64url = (buf) => Buffer.from(buf).toString('base64url');
  const randB64 = (n) => crypto.randomBytes(n).toString('base64url');
  const randHex = (n) => crypto.randomBytes(n).toString('hex');
  const uuid4 = () => crypto.randomUUID();
  const now = () => Math.floor(Date.now() / 1000);

  function loadOrGenKey(p) {
    try { return fs.readFileSync(p, 'utf8'); } catch (e) {}
    const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
    try { fs.writeFileSync(p, pem, { mode: 0o600 }); } catch (e) {}
    log(`[NX] clave RSA generada en ${p}`);
    return pem;
  }
  function pubJwk(privPem) { return crypto.createPublicKey(privPem).export({ format: 'jwk' }); } // {kty,n,e}
  function jwksFor(privPem, kid) {
    const j = pubJwk(privPem);
    return JSON.stringify({ keys: [{ kty: 'RSA', use: 'sig', alg: 'RS256', kid, n: j.n, e: j.e }] });
  }
  function signJWT(header, payload, privPem) {
    const data = b64url(JSON.stringify(header)) + '.' + b64url(typeof payload === 'string' ? payload : JSON.stringify(payload));
    const sig = crypto.sign('RSA-SHA256', Buffer.from(data), privPem);
    return data + '.' + b64url(sig);
  }

  const dir = __dirname;
  const dcertKey = loadOrGenKey(path.join(dir, 'dcert_key.pem'));
  const acertKey = loadOrGenKey(path.join(dir, 'acert_key.pem'));
  const baasKey  = loadOrGenKey(path.join(dir, 'baas_signing_key.pem'));
  const dcertKid = process.env.DCERT_KID || 'nx-dcert-1';
  const acertKid = process.env.ACERT_KID || 'nx-acert-1';
  const dcertJWKS = jwksFor(dcertKey, dcertKid);
  const acertJWKS = jwksFor(acertKey, acertKid);
  // BAAS: misma clave publicada bajo varios kid. El kid del access token BAAS es FIJO
  // (3083c1b2-...) segun la doc de ingenieria inversa (kinnay/NintendoClients).
  const BAAS_ACCESS_KID = '3083c1b2-5d68-434b-be32-11f915570500';
  const BAAS_ID_KID = process.env.BAAS_ID_KID || 'nx-baas-id-1';
  const baasJWKS = (() => {
    const j = pubJwk(baasKey);
    const mk = (kid) => ({ kty: 'RSA', use: 'sig', alg: 'RS256', kid, n: j.n, e: j.e });
    return JSON.stringify({ keys: [
      mk(BAAS_ACCESS_KID),
      mk(BAAS_ID_KID),
      mk(process.env.BAAS_KID || 'nextendo-baas-key-1'),
      mk('00000000-0000-0000-0000-000000000002'),
      mk('00000000-0000-0000-0000-000000000003'),
    ]});
  })();

  const deviceID = process.env.NX_DEVICE_ID || '4e457800deadbeef';
  const serial   = process.env.NX_SERIAL   || 'XAW10000000000';
  const x5t      = process.env.NX_X5T      || 'lkYHqHf2uXjNZ2UeDnW83GT_wa3-dH1KtPLVgxao3Rs';

  const mkDeviceToken = (clientID) => signJWT(
    { jku: 'https://dcert-lp1.ndas.srv.nintendo.net/keys', kid: dcertKid, typ: 'JWT', alg: 'RS256' },
    { sub: deviceID, iss: 'dauth-lp1.ndas.srv.nintendo.net', aud: clientID,
      exp: now() + 86400, iat: now() - 600, jti: uuid4(),
      nintendo: { sn: serial, pc: 'HAC', dt: 'NX Prod 1', 'x5t#S256': x5t, esv: randB64(33), ist: false } },
    dcertKey);
  const mkAppToken = (appID, appVer) => signJWT(
    { jku: 'https://acert-lp1.ndas.srv.nintendo.net/keys', kid: acertKid, typ: 'JWT', alg: 'RS256' },
    { sub: appID, iat: now() - 600, exp: now() + 86400, iss: 'aauth-lp1.ndas.srv.nintendo.net',
      jti: uuid4(), typ: 'application_auth_token', dvc: { di: deviceID, sn: serial },
      nintendo: { ai: appID, av: appVer, at: now(), edi: randB64(60), tbn: randB64(16), tbh: randB64(32),
        opp: 'MEMBERSHIP_REQUIRED', ph: 'SYSTEM', di: deviceID, sn: serial, pc: 'HAC', dt: 'NX Prod 1', ist: false, esv: randB64(33) } },
    acertKey);
  const mkContentsToken = (appID) => signJWT(
    { jku: 'https://acert-lp1.ndas.srv.nintendo.net/keys', kid: acertKid, typ: 'JWT', alg: 'RS256' },
    { sub: appID, iss: 'dragons.hac.lp1.dragons.nintendo.net',
      iat: now() - 600, exp: now() + 86400, jti: uuid4(), typ: 'contents_authorization_token',
      nintendo: { ai: appID, di: deviceID, sn: serial } },
    acertKey);

  // --- BAAS (cuenta Nintendo / token de acceso del dispositivo) ---
  // aud fijo = id de aplicacion BAAS de la consola (constante segun ingenieria inversa).
  const BAAS_AUD = 'ed9e2f05d286f7b8';
  const mkBaasAccessToken = (host) => signJWT(
    { jku: `https://${host}/1.0.0/internal_certificates`, kid: BAAS_ACCESS_KID, typ: 'JWT', alg: 'RS256' },
    { sub: BAAS_AUD, aud: BAAS_AUD, exp: now() + 10800, iat: now(), iss: `https://${host}`, jti: uuid4(),
      typ: 'token', 'bs:grt': 1, 'bs:sts': [385],
      nintendo: { dt: 'NX Prod 1', pc: 'HAC', di: deviceID, sn: serial, ist: false } },
    baasKey);

  // Usuario "dispositivo" fijo (la consola lo pide en /devices/snapshot: 231b837d597229d5).
  const BAAS_USER_ID = '231b837d597229d5';
  // bs:sts contiene enteros > 2^53: se emite como literal exacto (JS los redondearia).
  const BAAS_USER_STS = '[10414578180576298,272640,1,0,0,19316357715722240,16]';
  const mkBaasUserToken = (host, deviceAcctId) => {
    const payload = JSON.stringify({
      sub: BAAS_USER_ID, aud: BAAS_AUD, exp: now() + 10800, iat: now(), iss: `https://${host}`, jti: uuid4(),
      typ: 'token', 'bs:grt': 2, 'bs:did': deviceAcctId, 'bs:sts': '@@STS@@' }).replace('"@@STS@@"', BAAS_USER_STS);
    return signJWT({ jku: `https://${host}/1.0.0/internal_certificates`, kid: BAAS_ACCESS_KID, typ: 'JWT', alg: 'RS256' }, payload, baasKey);
  };
  const mkBaasIdToken = (host, deviceAcctId, appAuthToken) => {
    const p = { sub: BAAS_USER_ID, aud: BAAS_AUD, exp: now() + 10800, iat: now(), iss: `https://${host}`, jti: uuid4(),
      typ: 'id_token', 'bs:did': deviceAcctId };
    // SIEMPRE emitimos el claim `nintendo` con hm:true (membresia activa), venga o no
    // el appAuthNToken. CLAVE del bug "este usuario no puede utilizar las funciones en
    // linea": el login de CREAR/IMPORTAR el usuario (Linkalho) llega SIN appAuthNToken;
    // la consola fija el estado NSA del perfil a partir de ESTE idToken. Si va sin
    // nintendo.hm, marca al usuario "sin online" de forma persistente (aunque luego
    // mandemos tokens correctos). Antes el claim estaba dentro de `if (appAuthToken)`
    // -> en el import se perdia. nx-account de Nextendo siempre lo incluia: por eso
    // alla no aparecia el error.
    let n = {};
    if (appAuthToken) {
      try { n = JSON.parse(Buffer.from(appAuthToken.split('.')[1], 'base64url').toString('utf8')).nintendo || {}; } catch (e) {}
    }
    p.nintendo = { ai: n.ai || '0100000000001014', av: n.av || '00000000', at: now(), edi: n.edi || randB64(60),
      ph: 'GAME_SERVER', opp: 'MEMBERSHIP_REQUIRED', hm: true };
    return signJWT({ jku: `https://${host}/1.0.0/certificates`, kid: BAAS_ID_KID, typ: 'JWT', alg: 'RS256' }, p, baasKey);
  };

  const isNintendo = (host) => /\.nintendo\.(net|com)$/.test(host);

  // Devuelve true si la peticion era de Nintendo y ya se respondio.
  function handle(host, pathname, body, req, res) {
    const send = (obj, code = 200) => {
      res.writeHead(code, { 'content-type': 'application/json' });
      res.end(typeof obj === 'string' ? obj : JSON.stringify(obj));
    };
    // dcert / acert JWKS
    if (host.startsWith('dcert') && pathname === '/keys') { log('[NX] dcert /keys'); send(dcertJWKS); return true; }
    if (host.startsWith('acert') && pathname === '/keys') { log('[NX] acert /keys'); send(acertJWKS); return true; }

    // dauth
    if (host.startsWith('dauth') && pathname === '/v8/challenge') {
      log('[NX] dauth /v8/challenge'); send({ challenge: randB64(33), data: randB64(16) }); return true;
    }
    if (host.startsWith('dauth') && pathname === '/v8/device_auth_tokens') {
      let j = {}; try { j = JSON.parse(body.toString('utf8') || '{}'); } catch (e) {}
      const results = (j.token_requests || []).map((tr) => ({
        client_id: tr.client_id, device_auth_token: mkDeviceToken(tr.client_id), expires_in: 86400 }));
      log(`[NX] dauth /v8/device_auth_tokens -> ${results.length} token(s)`); send({ results }); return true;
    }
    if (host.startsWith('dauth') && pathname === '/v8/edge_tokens') {
      let j = {}; try { j = JSON.parse(body.toString('utf8') || '{}'); } catch (e) {}
      const exp = now() + 86400;
      const results = (j.token_requests || []).map((tr) => ({
        client_id: tr.client_id, vendor_id: tr.vendor_id,
        dtoken: `exp=${exp}~acl=%2F%2A~data=sub=${deviceID}.sn=${serial}.pc=HAC.id=${uuid4()}~hmac=${randHex(32)}`,
        expires_in: 86400 }));
      log(`[NX] dauth /v8/edge_tokens -> ${results.length}`); send({ results }); return true;
    }

    // aauth (form-urlencoded)
    if (host.startsWith('aauth') && pathname === '/v5/application_auth_token') {
      const form = new URLSearchParams(body.toString('utf8'));
      const appID = form.get('application_id') || '';
      const appVer = form.get('application_version') || '';
      log(`[NX] aauth /v5/application_auth_token appID=${appID} appVer=${appVer}`);
      send({ expires_in: 86400, application_auth_token: mkAppToken(appID, appVer),
        settings: [], online_play_policy: 'MEMBERSHIP_REQUIRED', policy_handler: 'SYSTEM' });
      return true;
    }

    // dragons (licencia / derecho a jugar online)
    if (host.startsWith('dragons')) {
      if (pathname === '/v2/contents_authorization_token_for_aauth/issue') {
        const appID = req.headers['nintendo-application-id'] || '0100f8f0000a2000';
        log(`[NX] dragons contents_authorization_token appID=${appID}`);
        send({ contents_authorization_token: mkContentsToken(appID) }); return true;
      }
      if (pathname === '/v2/elicense_archives/publish') { send({ elicense_archives: [] }); return true; }
      if (pathname === '/v2/rights/publish_device_linked_elicenses') { send({ elicense_archives: [] }); return true; }
      if (pathname.startsWith('/v2/elicense_archives/') && pathname.endsWith('/report')) { send('{}'); return true; }
      if (pathname === '/v2/penne_id') { send({ id: 'nxd' + uuid4(), password: randB64(24) }); return true; }
      if (pathname === '/v2/elicenses/exercise') { log('[NX] dragons elicenses/exercise -> 200 (derecho online)'); res.writeHead(200); res.end(); return true; }
      if (pathname === '/v2/elicenses/migration_state') { send({ state: 'COMPLETED', migration_state: 'NONE' }); return true; }
      if (pathname === '/v2/rights/available_elicenses') { log('[NX] dragons available_elicenses -> []'); send({ elicenses: [] }); return true; }
      // Clave de firma para "podar" elicenses caducadas. No tenemos nada que podar: clave dummy.
      if (pathname === '/v2/signing_key_for_pruning_elicenses/issue') {
        log('[NX] dragons signing_key_for_pruning_elicenses -> clave dummy');
        send({ signing_key: pubJwk(acertKey) }); return true;
      }
    }

    // --- BAAS (cuenta / NSA) ---
    if (host.includes('baas.nintendo.com')) {
      // JWKS para verificar los tokens (access/user en internal_certificates, id en certificates).
      if (pathname === '/1.0.0/certificates' || pathname === '/1.0.0/internal_certificates') {
        log('[NX] baas JWKS'); send(baasJWKS); return true;
      }
      // Login de dispositivo -> token de acceso anonimo (bs:grt=1). Bloqueador actual.
      if (pathname === '/1.0.0/application/token') {
        log('[NX] baas /1.0.0/application/token -> accessToken');
        send({ expiresIn: 10800, accessToken: mkBaasAccessToken(host), tokenType: 'Bearer' });
        return true;
      }
      // Login de cuenta de dispositivo (con/sin appAuthNToken).
      if (pathname === '/1.0.0/login') {
        const form = new URLSearchParams(body.toString('utf8'));
        const did = form.get('id') || '62b59faad4ea3423';
        const aat = form.get('appAuthNToken') || '';
        log(`[NX] baas /1.0.0/login id=${did} appAuthNToken=${aat ? 'si' : 'no'} -> user+idToken`);
        const t = now();
        const resp = { expiresIn: 10800,
          user: { id: BAAS_USER_ID, createdAt: t - 86400, updatedAt: t, analyticsOptedIn: false, country: form.get('naCountry') || 'CO',
            language: 'en-US', timezone: { name: 'UTC', utcOffsetSeconds: 0 }, birthday: '1990-01-01', gender: 'unspecified', isChild: false },
          idToken: mkBaasIdToken(host, did, aat), accessToken: mkBaasUserToken(host, did), tokenType: 'Bearer' };
        // Siempre con membresia activa: este login tambien se usa al CREAR/IMPORTAR el
        // usuario en la consola (sin appAuthNToken todavia), y si en ese momento no viene
        // el flag de membresia, la consola puede marcar el usuario como "sin online" para
        // siempre en su perfil local, aunque despues mandemos tokens correctos.
        resp.summary = { nintendo: { hasMembership: true } };
        send(resp); return true;
      }
      if (pathname === '/1.0.0/devices/snapshot') { log('[NX] baas /1.0.0/devices/snapshot -> {}'); send({}); return true; }
      // resto sin implementar: 404-log para capturar el siguiente paso.
    }

    // --- d4c (sun/aqua/atumn.*.d4c.nintendo.net) = ACTUALIZACION DE SISTEMA ---
    // NO lo manejamos a proposito. El codigo real de Nextendo (Prelude-Nro,
    // nextendo_apply.c seccion 4 + changelog nextendo_update.h v2.0.3) demuestra que
    // d4c NUNCA se redirige al mock: debe resolver al Nintendo REAL. Si lo rediriges
    // (o lo mandas a 0.0.0.0), el servicio nim no recibe meta de actualizacion valida
    // y guarda un FLAG PERSISTENTE -> "es necesario actualizar la consola" para siempre
    // (el "phantom update popup" que ellos arreglaron en v2.0.3). El fix es a nivel de
    // hosts file (no listar d4c), no aqui. Por eso no hay handler sun/aqua/atumn.

    // --- conntest (chequeo de conectividad del navegador/sistema) ---
    // Nextendo lo redirige al mock (nextendo_apply.c seccion 5) porque el Nintendo real
    // a veces lo bloquea -> "Funcion no disponible". Debe responder 200 + X-Organization:
    // Nintendo. Hosts: conntest.nintendowifi.net y ctest.cdn.nintendo.net.
    if (host === 'conntest.nintendowifi.net' || host.startsWith('ctest.') ||
        host.includes('.ctest.') || host === 'ctest.cdn.nintendo.net') {
      log(`[NX] conntest ${host}${pathname} -> 200 X-Organization: Nintendo`);
      const bodyC = Buffer.from(
        '<html><head><title>Conntest</title></head><body>ok</body></html>', 'utf8');
      if (req.method === 'HEAD') {
        res.writeHead(200, { 'content-type': 'text/html', 'x-organization': 'Nintendo',
          'content-length': String(bodyC.length) });
        res.end(); return true;
      }
      res.writeHead(200, { 'content-type': 'text/html', 'x-organization': 'Nintendo',
        'content-length': String(bodyC.length) });
      res.end(bodyC); return true;
    }

    // --- eShop (beach) / BCAT (bcat-topics, bcat-list): stubs sin contenido ---
    if (host.startsWith('beach.')) { log(`[NX] eshop ${pathname} -> stub vacio`); send({}); return true; }
    if (host.startsWith('bcat-topics') || host.startsWith('bcat-list')) {
      log(`[NX] bcat ${host}${pathname} -> sin topics/listas`);
      send({ topics: [], list: [] }); return true;
    }
    // --- bvc (CDN de verificacion de version, ej. HEAD /23-5-0 = firmware 23.5.0):
    // es un chequeo de version via CDN estatico, no un endpoint JSON. Un HEAD no
    // debe llevar cuerpo -- mandarle JSON (como hacia el stub de bcat) es invalido
    // y es sospechoso de causar el mensaje "es necesario actualizar la consola".
    // Devolvemos 200 sin cuerpo (como si el recurso de esa version existiera).
    if (host.startsWith('bvc-')) {
      log(`[NX] bvc ${host}${pathname} -> 200 sin cuerpo (ok de version)`);
      res.writeHead(200, { 'content-length': '0' });
      res.end();
      return true;
    }
    // --- pegasus (desconocido para nosotros): stub ---
    if (host.startsWith('pegasus.')) { log(`[NX] pegasus ${pathname} -> stub vacio`); send({}); return true; }
    // --- Penne: servicio de notificaciones push (sucesor de NPNS, no login de cuenta).
    // Esquema real confirmado (kinnay/NintendoClients wiki, Penne-Servers):
    //   val.*.penne.*  GET  /v1/frontlines     -> current_time, frontline_fqdn, persistent_connection_params_simple
    //   val.*.penne.*  POST /v1/login_tickets  -> expires_at, frontline_fqdn, issued_at,
    //                                             persistent_connection_params_simple, ticket
    //   god.*.penne.*  POST /v1/accounts/<id>/links  (penne_id, password, nsa_id_token) -> nsa_id
    //   god.*.penne.*  DELETE /v1/accounts/<id>       (penne_id) -> result:"ok"
    //   god.*.penne.*  DELETE /v1/accounts/<id>/links (penne_id, password) -> nsa_id
    //   god.*.penne.*  POST /v1/accounts/<id>/notification_tokens (id, application_id) -> notification_token
    // HALLAZGO: antes respondiamos {valid:true,result:'ok'} a /v1/login_tickets (forma
    // inventada, no real) -- la consola reintentaba la MISMA peticion ~40s despues porque
    // nunca recibia el "ticket"/frontline_fqdn/parametros que espera.
    const pccs = {
      awake: { count: 2, idle: 60, interval: 10 },
      sleep: { count: 1440, idle: 60, interval: 10 },
      ignore_rst: true, retry_count: 2, wait_sec: 3600,
    };
    const fro = (h) => `fro-4.${h.split('.').slice(1).join('.')}`; // val.X -> fro-4.X
    if (host.startsWith('val.') && host.includes('.penne.')) {
      const nowIso = () => new Date().toISOString();
      if (pathname === '/v1/frontlines') {
        log('[NX] penne /v1/frontlines -> frontline_fqdn+params');
        send({ current_time: nowIso(), frontline_fqdn: fro(host), persistent_connection_params_simple: pccs });
        return true;
      }
      if (pathname === '/v1/login_tickets') {
        log('[NX] penne /v1/login_tickets -> ticket+frontline_fqdn+params');
        const t = now();
        send({
          ticket: 'nxpt' + randHex(32),
          issued_at: t, expires_at: t + 4 * 86400,
          frontline_fqdn: fro(host),
          persistent_connection_params_simple: pccs,
        });
        return true;
      }
    }
    if (host.startsWith('god.') && host.includes('.penne.')) {
      const m = pathname.match(/^\/v1\/accounts\/([^/]+)(\/links|\/notification_tokens)?$/);
      if (m && req.method === 'POST' && m[2] === '/links') {
        log(`[NX] penne god accounts/${m[1]}/links -> nsa_id`); send({ nsa_id: BAAS_USER_ID }); return true;
      }
      if (m && req.method === 'DELETE' && m[2] === '/links') {
        log(`[NX] penne god DELETE accounts/${m[1]}/links -> nsa_id`); send({ nsa_id: BAAS_USER_ID }); return true;
      }
      if (m && req.method === 'POST' && m[2] === '/notification_tokens') {
        log(`[NX] penne god accounts/${m[1]}/notification_tokens -> token`); send({ notification_token: randHex(18) }); return true;
      }
      if (m && req.method === 'DELETE' && !m[2]) {
        log(`[NX] penne god DELETE accounts/${m[1]} -> ok`); send({ result: 'ok' }); return true;
      }
    }

    // --- Vermillion: pagina web de inicio de sesion / vinculacion de cuenta Nintendo ---
    // Esto corre dentro del WebApplet del sistema (navegador embebido), no dentro del juego.
    // Aun no sabemos el formato exacto de sus parametros: logueamos todo y mandamos un login
    // generico estilo Nextendo; si detectamos un parametro de retorno (redirect_uri / callback /
    // algo con "npf" o "://"), al enviar el formulario redirigimos ahi con un code de prueba.
    if (host.includes('.vermillion.')) {
      const fullUrl = req.url || pathname;
      log(`[NX] VERMILLION ${req.method} ${host}${fullUrl}`);
      let qp = {};
      try { qp = Object.fromEntries(new URL(fullUrl, `https://${host}`).searchParams); } catch (e) {}
      log(`[NX] VERMILLION query: ${JSON.stringify(qp)}`);
      if (req.method === 'POST') {
        log(`[NX] VERMILLION POST body: ${body.toString('utf8').slice(0, 500)}`);
      }
      let redirectKey = Object.keys(qp).find((k) => /redirect|callback/i.test(k)) ||
        Object.keys(qp).find((k) => /^npf|:\/\//.test(qp[k] || ''));
      const redirectTarget = redirectKey ? qp[redirectKey] : null;
      const state = qp.state || qp.nonce || '';
      // POST a un endpoint de API JSON (ej. /v1/devices/initialize), NO al formulario
      // de login HTML. HALLAZGO (log v16): mandarle la pagina HTML generica aqui
      // (como hacia antes el fallthrough de abajo) causaba 2 reintentos con backoff
      // ("socket hang up") justo despues, y es sospechoso de causar el mensaje
      // "es necesario actualizar la consola" -- la consola probablemente interpreta
      // un fallo persistente de /devices/initialize como setup incompleto.
      if (req.method === 'POST' && !pathname.endsWith('/login')) {
        log(`[NX] VERMILLION ${pathname} -> 200 json (init/otro, no login)`);
        send({ result: 'ok' });
        return true;
      }
      if (req.method === 'POST' && pathname.endsWith('/login')) {
        const code = 'nxlogin' + randHex(16);
        const sep = redirectTarget && redirectTarget.includes('#') ? '&' : '#';
        const dest = redirectTarget ? `${redirectTarget}${sep}code=${code}&state=${encodeURIComponent(state)}` : null;
        log(`[NX] VERMILLION login -> redirectTarget=${redirectTarget || '(ninguno)'} dest=${dest || '(ninguno)'}`);
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        res.end(dest
          ? `<!doctype html><meta charset="utf-8"><script>location.href=${JSON.stringify(dest)};</script>`
          : `<!doctype html><meta charset="utf-8"><body>No se detecto a donde volver (revisa mock-server.log, VERMILLION query).</body>`);
        return true;
      }
      // GET inicial: pagina de login generica (acepta cualquier usuario/clave, como dauth).
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(`<!doctype html><html><head><meta charset="utf-8">
<title>Nintendo Account</title>
<style>
body{font-family:sans-serif;background:#2d2d2d;color:#fff;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
.box{background:#3a3a3a;padding:32px;border-radius:8px;width:300px;text-align:center}
input{width:100%;box-sizing:border-box;padding:10px;margin:8px 0;border-radius:4px;border:none}
button{width:100%;padding:10px;border-radius:4px;border:none;background:#e60012;color:#fff;font-weight:bold;cursor:pointer}
</style></head><body>
<div class="box">
<h3>Iniciar sesion</h3>
<form method="POST" action="${pathname}${pathname.endsWith('/login') ? '' : '/login'}${fullUrl.includes('?') ? fullUrl.slice(fullUrl.indexOf('?')) : ''}">
<input name="email" placeholder="correo" value="dev@fc27-mock.local">
<input name="password" type="password" placeholder="contrasena" value="x">
<button type="submit">Entrar</button>
</form>
</div></body></html>`);
      return true;
    }

    return false;
  }

  log(`[NX] dauth listo: dcertKid=${dcertKid} acertKid=${acertKid} deviceID=${deviceID} serial=${serial}`);
  return { handle, isNintendo };
})();

server.on('request', (req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const body = Buffer.concat(chunks);
    const url = req.url || '';
    log(`[REQUEST] ${req.method} ${req.headers.host || req.headers[':authority'] || ''}${url} (HTTP/${req.httpVersion})`);
    log(`[HEADERS] ${JSON.stringify(req.headers)}`);
    if (body.length) {
      log(`[BODY] (${body.length} bytes) texto: ${body.slice(0, 1024).toString('utf8').replace(/[^\x20-\x7e]/g, '.')}`);
      // v10 CAPTURA gRPC: el cuerpo de una llamada gRPC es protobuf binario
      // (framing: 1 byte compressed-flag + 4 bytes length BE + mensaje). El
      // volcado en texto lo corrompe, asi que guardamos los bytes CRUDOS en hex
      // y base64 para poder decodificar los numeros de campo del protobuf.
      log(`[BODY-HEX] ${body.slice(0, 16384).toString('hex')}`);
      log(`[BODY-B64] ${body.slice(0, 16384).toString('base64')}`);
    }

    // --- Redirector Blaze ---
    if (url.includes('/redirector/getServerInstance')) {
      const xml = serverInstanceXml();
      log(`[RESP] getServerInstance -> ${BLAZE_HOST}:${BLAZE_PORT}\n${xml}`);
      res.writeHead(200, { 'content-type': 'application/xml' });
      res.end(xml);
      return;
    }
    if (url.includes('/redirector/getRedirectorEnv')) {
      const xml = redirectorEnvXml();
      log(`[RESP] getRedirectorEnv`);
      res.writeHead(200, { 'content-type': 'application/xml' });
      res.end(xml);
      return;
    }

    // --- Identidad Nintendo (dauth / aauth / dcert / acert / dragons / baas) ---
    const hostNoPort = (req.headers.host || req.headers[':authority'] || '').split(':')[0];
    const pathname = url.split('?')[0];
    if (NX.isNintendo(hostNoPort)) {
      if (NX.handle(hostNoPort, pathname, body, req, res)) return;
      // Host de Nintendo pero ruta que aun no manejamos: lo marcamos para portarlo
      // (el BODY-HEX de arriba trae el cuerpo exacto). 404 como hace baas-jwks.
      log(`[NX] !! NO MANEJADO ${req.method} ${hostNoPort}${pathname}  <- revisa BODY-HEX de arriba`);
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end('{}');
      return;
    }

    // Resto: 200 vacio por ahora (lo iremos completando segun los logs).
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{}');
  });
});

server.listen(PORT, '0.0.0.0', () => {
  log(`fc27-mock-server v21 (idToken SIEMPRE con nintendo.hm:true = fix "usuario sin funciones en linea" al importar cuenta) escuchando en 0.0.0.0:${PORT} (TLS, ALPN h2+http/1.1)`);
  log(`Logs tambien en: ${LOG_FILE}`);
});

// --- Servidor Blaze Fire2 (TEXTO PLANO) en 44325 ---
// HALLAZGO CERTIFICADO: el cliente NO habla TLS en este puerto. Manda bytes
// en claro que empiezan por "00 00 ..." (una cabecera TLS empezaria por
// 16 03). Son frames del protocolo binario Fire2 de Blaze. El primer paquete
// capturado (16 bytes, sin payload) es:
//
//   00 00 00 00 00 00 | 00 09 | 00 02 | 00 00 | NN 00 00 00
//   \___ len/meta ___/  comp    cmd    msgType   msgNum(LE)
//
//   component = 0x0009 = Blaze::Util   (confirmado por strings del binario)
//   command   = 0x0002 = Util::ping    (responde con PingResponse{serverTime})
//   msgNum    = byte 12, incrementa 0,1,2,3 entre reintentos (contador global)
//
// Estrategia incremental: respondemos al ping con un frame REPLY de payload
// VACIO (serverTime default=0) para validar PRIMERO solo la cabecera Fire2.
// Si es correcta, el cliente avanza a preAuth (con payload heat2 real que
// podremos decodificar). Logueamos TODO en crudo para no perder nada.

const FIRE2_HDR = 16;

// --- Codificador heat2 (TDF binario de Blaze) ---
// Tag de 4 chars -> 3 bytes (6 bits por char, primer char en los bits altos).
function heat2Tag(name) {
  let code = 0;
  for (let i = 0; i < 4; i++) {
    code = (code << 6) >>> 0;
    const c = i < name.length ? name.charCodeAt(i) : 0x20;
    code = (code | ((c - 0x20) & 0x3f)) >>> 0;
  }
  return [(code >> 16) & 0xff, (code >> 8) & 0xff, code & 0xff];
}
// Entero varint heat2: 1er byte = 6 bits + signo(0x40) + continuacion(0x80);
// siguientes = 7 bits + continuacion.
function heat2Int(value) {
  const out = [];
  const neg = value < 0;
  let u = neg ? -value : value;
  let b = u & 0x3f; u = Math.floor(u / 64);
  if (neg) b |= 0x40;
  if (u !== 0) b |= 0x80;
  out.push(b);
  while (u !== 0) {
    b = u & 0x7f; u = Math.floor(u / 128);
    if (u !== 0) b |= 0x80;
    out.push(b);
  }
  return out;
}
// PingResponse { STIM = serverTime } (tipo 0x00 = integer)
function pingResponsePayload() {
  const serverTime = Math.floor(Date.now() / 1000);
  return Buffer.from([...heat2Tag('STIM'), 0x00, ...heat2Int(serverTime)]);
}

// --- Encoder heat2 completo (miembros con tag) ---
const _tag = (n) => Buffer.from(heat2Tag(n));
const _vint = (v) => Buffer.from(heat2Int(v));
const _strVal = (s) => { const b = Buffer.from(s, 'latin1'); return Buffer.concat([_vint(b.length + 1), b, Buffer.from([0])]); };
const mInt = (n, v) => Buffer.concat([_tag(n), Buffer.from([0x00]), _vint(v)]);
const mStr = (n, s) => Buffer.concat([_tag(n), Buffer.from([0x01]), _strVal(s)]);
const mStruct = (n, body) => Buffer.concat([_tag(n), Buffer.from([0x03]), body, Buffer.from([0x00])]);
function mListInt(n, values) {
  const parts = [_tag(n), Buffer.from([0x04, 0x00]), _vint(values.length)];
  for (const v of values) parts.push(_vint(v));
  return Buffer.concat(parts);
}
function mMapStrStr(n, pairs) {
  const parts = [_tag(n), Buffer.from([0x05, 0x01, 0x01]), _vint(pairs.length)];
  for (const [k, v] of pairs) { parts.push(_strVal(k)); parts.push(_strVal(v)); }
  return Buffer.concat(parts);
}
function mMapStrStruct(n, pairs) {
  const parts = [_tag(n), Buffer.from([0x05, 0x01, 0x03]), _vint(pairs.length)];
  for (const [k, body] of pairs) { parts.push(_strVal(k)); parts.push(body); parts.push(Buffer.from([0x00])); }
  return Buffer.concat(parts);
}
const sBody = (...m) => Buffer.concat(m);

// PreAuthResponse (Util::preAuth, comp 9 cmd 7).
//
// HALLAZGO DECISIVO (v8): el SET DE MIEMBROS del PreAuthResponse de nivel superior.
// La v7 (basada en el capture Blaze 18.3 de FIFA22) mandaba 6 miembros que el
// PreAuthResponse MODERNO (Blaze3, el de FC/FIFA actuales) NO tiene: CLID, ESRC,
// HPLT, LQTK, MAID, RELT. Al leer CLID (que no es miembro de su PreAuthResponse),
// el decoder de FC27 falla -> rechazo INSTANTANEO ("perdiste la conexion"). Y le
// faltaban ANON y PTAG.
//
// Schema CORRECTO verificado contra: (a) la def Blaze3SDK de PreAuthResponse
// (Aim4kill/BlazeSDK), y (b) el binario REAL de FC27: ANON(0x86EBEE) y PTAG
// (0xC34867) EXISTEN en FC27; CNGN (que Blaze3SDK si lista) NO existe en FC27 (0).
// Set final (13 miembros, orden ascendente por tag, como exige heat2):
//   ANON(bool) ASRC CIDS CONF INST MINR NASP PILD PLAT PTAG QOSS RSRC SVER
// QOSS (QosConfigInfo) y CONF (FetchConfigResponse{map}) se mantienen: ya eran
// correctos para FC27 (QOSS=CQFR/CQRR/LTPS/QCNF/SQRR/VERS; BWPS NO existe en FC27).
// NASP (PersonaNamespace): el capture Steam traia "steam"; para Switch usamos
// "cem_ea_id" (namespace de cuenta EA, presente en el binario FC27). Configurable.
const PLAT = process.env.BLAZE_PLAT || 'nx';
function preAuthResponsePayload() {
  // CONF: 22 pares exactos del capture autentico (orden alfabetico, como EA).
  const confMap = [
    ['associationListSkipInitialSet', '1'],
    ['autoReconnectEnabled', '0'],
    ['cachedUserRefreshInterval', '1s'],
    ['clientUserMetricsUpdateRate', '60000'],
    ['connIdleTimeout', '40s'],
    ['defaultRequestTimeout', '20s'],
    ['maxReconnectAttempts', '30'],
    ['nonResumableTimeoutScale', '2.0'],
    // DIAGNOSTICO v9: nucleus apunta a un host que el dns.mitm YA redirige a este
    // server. Si el preAuth parsea bien y el cliente avanza al login, su HTTPS
    // caera AQUI y lo veremos en el log (en vez de irse a la EA real). Si el
    // preAuth aun falla, nunca llegara.
    ['nucleusConnect', 'https://spring25.client.blazeredirector.ea.com'],
    ['nucleusConnectTrusted', 'https://spring25.client.blazeredirector.ea.com'],
    ['nucleusPortal', 'https://spring25.client.blazeredirector.ea.com'],
    ['nucleusProxy', 'https://spring25.client.blazeredirector.ea.com'],
    ['pinGameId', '1114185'],
    // DIAGNOSTICO v9: pingPeriod distintivo (7s). El keepalive Fire2 sale cada
    // pingPeriod. keepalive a ~7s => parseo TODO el preAuth con exito => falla el
    // PASO SIGUIENTE. keepalive a ~20s => el preAuth aun no parsea.
    ['pingPeriod', '7s'],
    ['userManagerMaxCachedUsers', '0'],
    ['voipHeadsetUpdateRate', '1000'],
    ['voipSTTKey', 'WyxniILoTMoQmOTt59Fm1UmmgNCGTjHK9IteeBuVmLJW'],
    ['voipSTTProfile', '66307'],
    ['voipSTTUrl', 'wss://api.us-east.speech-to-text.watson.cloud.ibm.com/instances/8c634ca8-54fe-4343-9c49-a220abdfaff8/v1/recognize'],
    ['voipTTSKey', 'aEGd0oPu7C0rMC68m1LnPPA_spzZxb1G5a0bb8AB1flW'],
    ['voipTTSProvider', '1'],
    ['voipTTSUrl', 'https://api.us-east.text-to-speech.watson.cloud.ibm.com/instances/2b0cea2f-92c8-48ab-808d-65d5ed6c7390/v1/synthesize'],
  ];
  // QOSS: estructura Blaze 18+ real -> CQFR, CQRR, LTPS<map>, QCNF<struct>, SQRR, VERS.
  const ltps = mMapStrStruct('LTPS', [
    ['gcp-dsm', sBody(mStr('PSA', '34.58.228.36'), mInt('PSP', 4001))],
    ['gcp-fra', sBody(mStr('PSA', '34.159.18.119'), mInt('PSP', 4001))],
    ['gcp-sin', sBody(mStr('PSA', '34.142.164.137'), mInt('PSP', 4001))],
  ]);
  const qcnf = mStruct('QCNF', sBody(
    mInt('DPSP', 4001),
    mStr('QCA', 'qoscoordinator.gameservices.ea.com'),
    mInt('QCP', 10010),
    mStr('QPR', 'dingo-1-common'),
  ));
  const qoss = mStruct('QOSS', sBody(
    mInt('CQFR', 300000000),
    mInt('CQRR', 0),
    ltps,
    qcnf,
    mInt('SQRR', 15000000),
    mInt('VERS', 1),
  ));
  // Set de miembros del PreAuthResponse MODERNO (Blaze3 / FC27 19.2), en orden
  // ascendente por tag. ANON y MINR son Bool (en heat2 van como int 0/1, tipo 0).
  return Buffer.concat([
    mInt('ANON', 0),                                  // ANON AnonymousChildAccountsEnabled (bool) 0x86EBEE
    mStr('ASRC', '318307'),                           // ASRC AuthenticationSource
    mListInt('CIDS', [30728,1,30729,30730,30731,4,30732,7,9,33,10,63490,403,13,15,30720,30721,30722,30723,30724,30725,30726,30727]),
    mStruct('CONF', mMapStrStr('CONF', confMap)),     // CONF Config (FetchConfigResponse{CONF map})
    mStr('INST', 'dingo-1-nx'),                       // INST InstanceName
    mInt('MINR', 0),                                  // MINR UnderageSupported (bool)
    mStr('NASP', process.env.BLAZE_NASP || 'cem_ea_id'), // NASP PersonaNamespace
    mStr('PILD', ''),                                 // PILD LegalDocGameIdentifier
    mStr('PLAT', PLAT),                               // PLAT Platform
    mStr('PTAG', ''),                                 // PTAG ParentalConsentEntitlementTag
    qoss,                                             // QOSS QosSettings (QosConfigInfo)
    mStr('RSRC', '318307'),                           // RSRC RegistrationSource
    mStr('SVER', 'Blaze 19.2.0.0'),                   // SVER ServerVersion
  ]);
}

// HALLAZGO: el msgType va en el byte 13 (3 bits altos), NO en el byte 10.
// El byte 10 es el byte ALTO del msgNum -> escribir ahi corrompia el msgNum y
// el cliente no podia emparejar la respuesta con su ping. Ahora respetamos el
// msgNum y marcamos msgType en el byte 13. Reply=1 (0x20), PingReply=5 (0xA0).
// Confirmado: ping = Reply(1) + PingResponse{serverTime}. Diagnostico de cierre
// por tiempo (ver handler 'close').

// Layout Fire2 de 16 bytes (confirmado por RE comunitario de FIFA + mis bytes):
//   @0-3   size (uint32 BE)       longitud del payload
//   @4-5   metadata size (uint16 BE)
//   @6-7   component (uint16 BE)
//   @8-9   command (uint16 BE)
//   @10-12 msgNum (3 bytes BE)
//   @13    msgType en los 3 bits altos (<<5); 5 bits bajos = options
//   @14-15 reservado/options
// msgType: Message=0, Reply=1, Notification=2, ErrorReply=3, Ping=4, PingReply=5
function parseFire2Header(buf) {
  if (buf.length < FIRE2_HDR) return null;
  return {
    size: buf.readUInt32BE(0),
    metaSize: buf.readUInt16BE(4),
    component: buf.readUInt16BE(6),
    command: buf.readUInt16BE(8),
    msgNum: (buf[10] << 16) | (buf[11] << 8) | buf[12],
    msgType: (buf[13] >> 5) & 0x7,
    options: buf[13] & 0x1f,
  };
}

// Construye un frame REPLY: copia la cabecera de la peticion, marca msgType
// de respuesta (en msgTypeOff con msgTypeVal) y pone longitud = payload.length.
// Construye un frame respuesta: eco de component@6, command@8 y msgNum@10-12
// (para que el cliente empareje), size@0-3 = longitud del payload, y msgType
// en los 3 bits altos del byte 13.
function buildFire2Reply(reqBuf, payload, msgTypeVal) {
  const h = Buffer.alloc(FIRE2_HDR);
  reqBuf.copy(h, 0, 0, FIRE2_HDR);      // eco (component, command, msgNum@10-12)
  const plen = payload ? payload.length : 0;
  h.writeUInt32BE(plen >>> 0, 0);       // size @0-3
  h.writeUInt16BE(0, 4);                // metadata size @4-5 = 0
  h[13] = ((msgTypeVal & 0x7) << 5) | (h[13] & 0x1f);   // msgType en bits altos
  return payload && plen ? Buffer.concat([h, payload]) : h;
}

const blazeServer = net.createServer((socket) => {
  const peer = `${socket.remoteAddress}:${socket.remotePort}`;
  log(`[BLAZE-CONN] conexion TCP (texto plano) desde ${peer}`);
  let acc = Buffer.alloc(0);
  let lastReplyTime = null;
  let lastVariant = null;

  socket.on('data', (data) => {
    log(`[BLAZE-RX] (${data.length} bytes) hex: ${data.toString('hex')}`);
    acc = Buffer.concat([acc, data]);

    // Parsear tantos frames completos como haya. size = uint32 @0-3.
    // Si quedara desalineado, el hex crudo de arriba conserva todo igualmente.
    while (acc.length >= FIRE2_HDR) {
      const h = parseFire2Header(acc);
      let payloadLen = h.size;                    // size = uint32 @0-3
      if (payloadLen > 0x100000) {               // desencuadre: longitud absurda
        log(`[BLAZE-WARN] longitud improbable (${payloadLen}); no parseo frames, ` +
            `revisa el hex crudo [BLAZE-RX] de arriba`);
        break;
      }
      const frameLen = FIRE2_HDR + payloadLen;
      if (acc.length < frameLen) break;          // frame incompleto, esperar mas
      const frame = acc.slice(0, frameLen);
      acc = acc.slice(frameLen);

      log(`[BLAZE-FRAME] component=0x${h.component.toString(16)} command=0x${h.command.toString(16)} ` +
          `msgNum=${h.msgNum} msgType=${h.msgType} options=${h.options} size=${payloadLen} ` +
          `full=${frame.toString('hex')}`);
      if (payloadLen > 0) {
        const pl = frame.slice(FIRE2_HDR);
        log(`[BLAZE-PAYLOAD] (${pl.length} bytes) hex: ${pl.toString('hex')}`);
        log(`[BLAZE-PAYLOAD] texto: ${pl.toString('utf8').replace(/[^\x20-\x7e]/g, '.')}`);
      }

      // Dispatch por (msgType, component, command).
      if (h.msgType === 4) {
        // PING a nivel Fire2 (keepalive) -> PingReply (msgType=5), vacio.
        socket.write(buildFire2Reply(frame, null, 5));
        log(`[BLAZE-TX] Fire2 PingReply (msgType=5)`);
      } else if (h.component === 0x0009 && h.command === 0x0002) {
        // Util::ping -> PingResponse (Reply + serverTime). FORMATO CONFIRMADO.
        socket.write(buildFire2Reply(frame, pingResponsePayload(), 1));
        log(`[BLAZE-TX] Util::ping -> PingResponse`);
      } else if (h.component === 0x0009 && h.command === 0x0007) {
        // Util::preAuth -> PreAuthResponse (Reply + config).
        const payload = preAuthResponsePayload();
        socket.write(buildFire2Reply(frame, payload, 1));
        log(`[BLAZE-TX] Util::preAuth -> PreAuthResponse (${payload.length} bytes)`);
      } else {
        // Desconocido: eco de REPLY vacio para no romper el flujo y ver que sigue.
        socket.write(buildFire2Reply(frame, null, 1));
        log(`[BLAZE-TX] (generico) reply vacio comp=0x${h.component.toString(16)} cmd=0x${h.command.toString(16)}`);
      }
      lastReplyTime = Date.now();
      lastVariant = `comp0x${h.component.toString(16)}/cmd0x${h.command.toString(16)}`;
    }
  });

  socket.on('close', (hadError) => {
    if (lastReplyTime != null) {
      const dt = Date.now() - lastReplyTime;
      const diag = dt < 2000
        ? 'RECHAZO INMEDIATO tras la ultima respuesta (contenido invalido: payload/heat2)'
        : (dt > 8000
            ? 'TIMEOUT ~10s tras la ultima respuesta (no aceptada)'
            : `cierre a los ${dt}ms tras la ultima respuesta`);
      log(`[BLAZE-DIAG] ultimo="${lastVariant}" -> ${diag}`);
    }
    log(`[BLAZE-CIERRE] desde ${peer} hadError=${hadError} (sobran ${acc.length} bytes sin parsear)`);
  });
  socket.on('error', (err) => {
    log(`[BLAZE-ERROR] ${err.message}`);
  });
});

blazeServer.on('error', (err) => {
  log(`[BLAZE-SRV-ERROR] ${err.message}`);
});

blazeServer.listen(BLAZE_REDIRECTOR_PORT, '0.0.0.0', () => {
  log(`fc27-mock-server (Blaze Fire2 TEXTO PLANO) escuchando en 0.0.0.0:${BLAZE_REDIRECTOR_PORT}`);
});

process.on('uncaughtException', (err) => {
  log(`[FATAL] ${err.stack || err}`);
});
