const BASE_URL = process.env.TEST_BASE_URL || 'http://127.0.0.1:3000';

async function runHardenedSecurityTests() {
  console.log(`Running Hardened Security Verification against ${BASE_URL}...\n`);

  // 1. Verify Security Headers & CSP
  const resHome = await fetch(`${BASE_URL}/`);
  const nosniff = resHome.headers.get('x-content-type-options');
  const frameOptions = resHome.headers.get('x-frame-options');
  const referrerPolicy = resHome.headers.get('referrer-policy');
  const csp = resHome.headers.get('content-security-policy');
  console.log('1. Security Headers & CSP:');
  console.log('   - X-Content-Type-Options:', nosniff === 'nosniff' ? 'PASS (nosniff)' : 'FAIL');
  console.log('   - X-Frame-Options:', frameOptions === 'SAMEORIGIN' ? 'PASS (SAMEORIGIN)' : 'FAIL');
  console.log('   - Referrer-Policy:', referrerPolicy === 'strict-origin-when-cross-origin' ? 'PASS' : 'FAIL');
  console.log('   - Content-Security-Policy:', csp && csp.includes("object-src 'none'") ? 'PASS' : 'FAIL');

  // 2. Verify Private Routes Reject Unauthenticated & Forged x-user-id Requests (401)
  const resAiNoAuth = await fetch(`${BASE_URL}/api/ai/generate-template`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ prompt: 'test' })
  });
  console.log('2. Unauthenticated AI generation blocked:', resAiNoAuth.status === 401 ? 'PASS (401)' : 'FAIL (' + resAiNoAuth.status + ')');

  const resForgedHeader = await fetch(`${BASE_URL}/api/credentials`, {
    headers: { 'x-user-id': 'forged_attacker_uid' }
  });
  console.log('   Forged x-user-id without signed token rejected:', resForgedHeader.status === 401 ? 'PASS (401)' : 'FAIL (' + resForgedHeader.status + ')');

  // 3. Verify Debug Route is Disabled (403)
  const resDemo = await fetch(`${BASE_URL}/api/auth/demo`);
  console.log('3. Demo Debug endpoint disabled:', resDemo.status === 403 ? 'PASS (403)' : 'FAIL (' + resDemo.status + ')');

  // 4. Register Authenticated User & Test SSRF + Signed Token Enforcement
  const testEmail = `sec_${Date.now()}@example.com`;
  const resReg = await fetch(`${BASE_URL}/api/auth/register`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: testEmail, password: 'StrongPassword!123', displayName: 'Security Test' })
  });
  const regData = await resReg.json();
  console.log('4. Signed session token issued on registration:', resReg.status === 200 && !!regData.token ? 'PASS' : 'FAIL');

  const resSsrf = await fetch(`${BASE_URL}/api/credentials`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${regData.token}`
    },
    body: JSON.stringify({
      senderEmail: testEmail,
      appPassword: 'abcd efgh ijkl mnop',
      smtpHost: '127.0.0.1',
      smtpPort: 587
    })
  });
  console.log('5. SMTP SSRF host (127.0.0.1) blocked:', resSsrf.status === 400 ? 'PASS (400)' : 'FAIL (' + resSsrf.status + ')');

  // 5. Verify Authenticated Account Self-Deletion (DPDP / GDPR)
  const resDeleteNoAuth = await fetch(`${BASE_URL}/api/auth/account`, {
    method: 'DELETE',
    headers: { 'x-user-id': regData.user.uid }
  });
  console.log('6. Account deletion without signed token blocked:', resDeleteNoAuth.status === 401 ? 'PASS (401)' : 'FAIL');

  const resDeleteAuth = await fetch(`${BASE_URL}/api/auth/account`, {
    method: 'DELETE',
    headers: { 'Authorization': `Bearer ${regData.token}` }
  });
  const dataDelete = await resDeleteAuth.json();
  console.log('   Account deletion with signed token succeeds:', dataDelete.success ? 'PASS (Data permanently wiped)' : 'FAIL');

  // 6. Verify Rate Limiter on Auth
  console.log('7. Testing Auth Rate Limiting (13 rapid calls)...');
  let rateLimited = false;
  for (let i = 0; i < 14; i++) {
    const resAuth = await fetch(`${BASE_URL}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'attacker@evil.com', password: 'wrong' })
    });
    if (resAuth.status === 429) {
      rateLimited = true;
      break;
    }
  }
  console.log('   Brute-force protection trigger:', rateLimited ? 'PASS (429 Rate Limited)' : 'FAIL');

  console.log('\nAll Hardened Security Checks Completed!');
}

runHardenedSecurityTests().catch(err => {
  console.error('Test error:', err);
  process.exit(1);
});
