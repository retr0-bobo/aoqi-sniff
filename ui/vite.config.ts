import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { viteSingleFile } from 'vite-plugin-singlefile';

// One self-contained index.html so the DLL can embed it with include_str!.
export default defineConfig({
  plugins: [react(), viteSingleFile()],
  build: { outDir: 'dist', emptyOutDir: true, target: 'es2022' },
  server: { port: 5173, proxy: { '/events': 'http://127.0.0.1:17890', '/control': 'http://127.0.0.1:17890', '/clear': 'http://127.0.0.1:17890' } },
});