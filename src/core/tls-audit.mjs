import tls from 'node:tls';

export function auditTls(domain, timeoutMs = 6000) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (result) => {
      if (!settled) {
        settled = true;
        resolve(result);
      }
    };

    const socket = tls.connect(
      {
        host: domain,
        port: 443,
        servername: domain,
        rejectUnauthorized: false,
        timeout: timeoutMs,
      },
      () => {
        try {
          const protocol = socket.getProtocol();
          const cipher = socket.getCipher();
          const cert = socket.getPeerCertificate(false);
          const authorized = socket.authorized;
          const authError = socket.authorizationError || null;

          if (!cert || !cert.valid_to) {
            socket.destroy();
            return done({
              reachable: true,
              authorized: false,
              error: 'No peer certificate returned',
            });
          }

          const validToDate = new Date(cert.valid_to);
          const validFromDate = new Date(cert.valid_from);
          const daysUntilExpiry = Math.floor((validToDate.getTime() - Date.now()) / (1000 * 60 * 60 * 24));

          socket.destroy();
          done({
            reachable: true,
            authorized,
            authorizationError: authorized ? null : String(authError),
            protocol,
            cipher: cipher ? cipher.name : null,
            issuer: cert.issuer ? cert.issuer.O || cert.issuer.CN || 'Unknown' : 'Unknown',
            subject: cert.subject ? cert.subject.CN || domain : domain,
            validFrom: validFromDate.toISOString(),
            validTo: validToDate.toISOString(),
            daysUntilExpiry,
            isExpired: daysUntilExpiry < 0,
            expiringSoon: daysUntilExpiry >= 0 && daysUntilExpiry <= 21,
            isModernTls: protocol === 'TLSv1.3' || protocol === 'TLSv1.2',
          });
        } catch (err) {
          socket.destroy();
          done({
            reachable: false,
            authorized: false,
            error: err.message,
          });
        }
      }
    );

    socket.on('timeout', () => {
      socket.destroy();
      done({ reachable: false, authorized: false, error: 'TLS_TIMEOUT' });
    });

    socket.on('error', (err) => {
      socket.destroy();
      done({ reachable: false, authorized: false, error: err.code || err.message });
    });
  });
}
