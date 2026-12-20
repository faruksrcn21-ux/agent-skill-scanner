// Fake, non-working secrets for masking tests (T-J2). They are assembled at runtime so that no
// secret-shaped literal appears in the repository (and secret scanners do not flag the test files).
const body = (length: number, alphabet = 'Ab3Xy9Qz7K'): string =>
  Array.from({ length }, (_, i) => alphabet[i % alphabet.length]).join('');

export const fake = {
  openai: () => ['sk', 'proj', body(40)].join('-'),
  anthropic: () => ['sk', 'ant', 'api03', body(60)].join('-'),
  github: () => ['gh', 'p_', body(36)].join(''),
  githubPat: () => ['github', 'pat', body(40)].join('_'),
  aws: () => ['AK', 'IA', body(16, 'ABCDEFGH23')].join(''),
  slack: () => ['xo', 'xb-', body(24, '0123456789')].join(''),
  google: () => ['AI', 'za', body(35)].join(''),
  stripe: () => ['sk', 'live', body(24)].join('_'),
  npm: () => ['np', 'm_', body(36)].join(''),
  huggingface: () => ['h', 'f_', body(34)].join(''),
  jwt: () => ['ey', 'J', body(20), '.', 'ey', 'J', body(30), '.', body(43)].join(''),
  privateKey: () =>
    ['-----BEGIN ', 'RSA PRIVATE KEY-----\n', `${body(64)}\n`.repeat(5), '-----END ', 'RSA PRIVATE KEY-----'].join(''),
  password: () => body(14, 'hunter2xyz'),
  /** Secrets of webhook and bot addresses, without the host (the T-J2 guard keeps real hosts out of URLs here). */
  discordWebhookSecret: () => body(68, 'Ab3-Xy9_Qz'),
  slackWebhookPath: () => ['T', body(10, 'ABCDEFGH23'), '/B', body(10, 'ABCDEFGH23'), '/', body(24)].join(''),
  telegramBotSecret: () => ['AA', body(33)].join(''),
};
