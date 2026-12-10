import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// The browser calls /api on the same origin. Vite forwards those requests to Flask.
// This avoids enabling permissive CORS for local development.
export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    strictPort: true,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:5000',
        changeOrigin: true,
        secure: false
      }
    }
  }
});
