import { createClient, legacyConnect } from 'acme-sdk';
import { missingHelper } from 'acme-sdk/subpath';
import { formatDate } from 'lodash-mini';

export function run() {
  const client = createClient({ endpoint: 'local' });
  return { client, legacy: legacyConnect(), missing: missingHelper(), today: formatDate(new Date()) };
}
