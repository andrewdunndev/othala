// Entry of dist/server/listen.mjs: the env check runs first, then the listener module (and config.ts) loads.
import { assertStartupEnv } from './startup-env';

assertStartupEnv();
await (await import('./listen')).serve();
