import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const backendPort = process.env.VITE_BACKEND_PORT || process.env.BACKEND_PORT || '8000';
const frontendPort = parseInt(process.env.VITE_PORT || process.env.PORT || '5173', 10);

export default defineConfig({
  plugins: [react()],
  server: {
    port: frontendPort,
    host: true,
    proxy: {
      '/api': {
        target: `http://127.0.0.1:${backendPort}`,
        changeOrigin: true
      }
    }
  },
  build: {
    // Raise the warning threshold to 1600 kB so the existing bundle
    // doesn't trigger spurious CI warnings while we split it.
    chunkSizeWarningLimit: 1600,
    rollupOptions: {
      output: {
        manualChunks: {
          // React core — tiny, rarely changes
          'vendor-react': ['react', 'react-dom'],
          // React Flow graph renderer — large, infrequently updated
          'vendor-reactflow': ['reactflow'],
          // Recharts data-viz library
          'vendor-recharts': ['recharts'],
          // Lucide icon set
          'vendor-lucide': ['lucide-react'],
        }
      }
    }
  }
});
