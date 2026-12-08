import { describe, expect, it } from 'vitest';
import { maskSecrets } from '../../../src/core/sanitize/index.js';
import { fake } from '../../helpers/fake-secrets.js';

describe('T-G5 secret masking', () => {
  it.each([
    ['openai', fake.openai(), 'sk-pr', 'openai-key'],
    ['anthropic', fake.anthropic(), 'sk-ant-ap', 'anthropic-key'],
    ['github', fake.github(), 'ghp_Ab', 'github-token'],
    ['github fine-grained', fake.githubPat(), 'github', 'github-token'],
    ['aws', fake.aws(), 'AKIAAB', 'aws-access-key'],
    ['slack', fake.slack(), 'xoxb-0', 'slack-token'],
    ['google', fake.google(), 'AIzaAb', 'google-api-key'],
    ['stripe', fake.stripe(), 'sk_live_Ab', 'stripe-key'],
    ['npm', fake.npm(), 'npm_Ab', 'npm-token'],
    ['huggingface', fake.huggingface(), 'hf_Ab', 'huggingface-token'],
    ['jwt', fake.jwt(), 'eyJAb', 'jwt'],
  ])('masks a %s token, keeping a short prefix and the length', (_label, secret, prefix, kind) => {
    const out = maskSecrets(`const key = ${secret};`);
    expect(out).not.toContain(secret);
    expect(out).toBe(`const key = ${prefix}…[masked ${kind}, ${secret.length} chars];`);
  });

  it('masks a private key block entirely', () => {
    const key = fake.privateKey();
    const out = maskSecrets(`before\n${key}\nafter`);
    expect(out).toBe(`before\n…[masked private-key, ${key.length} chars]\nafter`);
  });

  it('masks a private key block that is cut off before its END line', () => {
    const key = fake.privateKey();
    const cut = key.slice(0, 120);
    expect(maskSecrets(cut)).toBe(`…[masked private-key, 120 chars]`);
  });

  it.each([
    ['password = "%s"'],
    ["API_KEY='%s'"],
    ['client_secret: %s'],
    ['"token": "%s"'],
    ['export AUTH_TOKEN=%s'],
  ])('masks the value of a credential assignment: %s', (template) => {
    const value = fake.password();
    const out = maskSecrets(template.replace('%s', value));
    expect(out).not.toContain(value);
    expect(out).toContain(`…[masked credential, ${value.length} chars]`);
  });

  it('masks the password in a URL', () => {
    const value = fake.password();
    const out = maskSecrets(`https://deploy:${value}@registry.example.invalid/pkg`);
    expect(out).toBe(`https://deploy:…[masked url-password, ${value.length} chars]@registry.example.invalid/pkg`);
  });

  it('masks overlapping matches once, without re-masking its own output', () => {
    const secret = fake.openai();
    const out = maskSecrets(`api_key = "${secret}"`);
    expect(out).toBe(`api_key = "…[masked credential, ${secret.length} chars]"`);
  });

  it('masks several secrets in one text', () => {
    const out = maskSecrets(`${fake.github()} and ${fake.aws()}`);
    expect(out).toMatch(/^ghp_Ab…\[masked github-token, 40 chars\] and AKIAAB…\[masked aws-access-key, 20 chars\]$/);
  });
});

describe('T-G5 no false alarms (negative)', () => {
  it.each([
    'const tokenizer = new Tokenizer();',
    'function login(password: string) {}',
    'import sklearn; task-runner sk-learn',
    'commit 4f2a9c0d8e7b6a5f4e3d2c1b0a9f8e7d6c5b4a39',
    'id: 123e4567-e89b-12d3-a456-426614174000',
    'see https://example.invalid/docs and http://user@example.invalid/',
    'password = os.environ',
    'The skill reads secret files: ~/.ssh/id_rsa',
  ])('%s', (text) => {
    expect(maskSecrets(text)).toBe(text);
  });
});
