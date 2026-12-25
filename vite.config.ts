import { defineConfig } from 'vitest/config';

export default defineConfig({
  root: 'src/web',
  build: {
    outDir: '../../dist',
    emptyOutDir: true,
    // Inline data: URLs would be blocked by the server's security policy.
    assetsInlineLimit: 0,
    rolldownOptions: { input: ['src/web/index.html', 'src/web/lab.html'] },
  },
  test: { root: '.', include: ['tests/**/*.test.ts'] },
});
