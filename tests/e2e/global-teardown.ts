import { HOME, quitInstance } from './lib/env';

export default async function globalTeardown() {
  await quitInstance(HOME);
}
