// MOCK DATA (Module 1). Replaced by real analysis output in later modules.
// The URL is plain text only. It is never rendered as a link or fetched.
export const mockResult = {
  rawInput: 'http://secure-login.paypa1-verify.example.xyz:8080/account/update?session=abc123&redirect=http://evil.example',
  riskLevel: 'high', // 'low' | 'medium' | 'high'
  score: 82,
  summary: 'Several strong phishing indicators were found. Do not open this link.',
  parsed: {
    scheme: 'http',
    host: 'secure-login.paypa1-verify.example.xyz',
    port: '8080',
    path: '/account/update',
    query: 'session=abc123&redirect=http://evil.example',
    fragment: '',
  },
  findings: [
    { id: 'm1', severity: 'high', title: 'Connection is not encrypted', detail: 'The link uses http, so data sent to this site can be read by others.' },
    { id: 'm2', severity: 'high', title: 'Look-alike brand name', detail: 'The host contains "paypa1", which imitates a well-known brand using a digit in place of a letter.' },
    { id: 'm3', severity: 'medium', title: 'Unusual port number', detail: 'Port 8080 is not used by normal consumer login pages.' },
    { id: 'm4', severity: 'medium', title: 'Redirect target inside the query', detail: 'The query string contains a second URL, a common way to hide the final destination.' },
    { id: 'm5', severity: 'low', title: 'Login-style wording in the host', detail: 'Words like "secure", "login" and "verify" are often used to build false trust.' },
  ],
}
