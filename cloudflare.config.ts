import {defineConfig} from 'cf/config';
export default defineConfig({worker:{name:'dmarc-rollout-evidence-studio',entrypoint:'./worker.mjs',compatibilityDate:'2026-12-20',compatibilityFlags:['nodejs_compat']}});
