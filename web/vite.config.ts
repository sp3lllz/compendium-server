import { defineConfig } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';

export default defineConfig({
  plugins: [svelte()],
  server: { proxy: { '/v1': 'http://127.0.0.1:8080' } },
  build: { target: 'es2022', sourcemap: false },
});
