import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  server: {
    host: '0.0.0.0',
    port: 3000,
    open: false,
    proxy: {
      '/auth': 'http://127.0.0.1:8000',
      '/db': 'http://127.0.0.1:8000',
      '/stats': 'http://127.0.0.1:8000',
      '/logs': 'http://127.0.0.1:8000',
      '/settings': 'http://127.0.0.1:8000',
      '/users': 'http://127.0.0.1:8000',
      '/simulate': 'http://127.0.0.1:8000',
      '/telemetry': 'http://127.0.0.1:8000',
      '/action': 'http://127.0.0.1:8000',
      '/train': 'http://127.0.0.1:8000',
      '/detect': 'http://127.0.0.1:8000',
      '/notifications': 'http://127.0.0.1:8000',
      '/ws': {
        target: 'ws://127.0.0.1:8000',
        ws: true,
      },
    },
  },
});
