import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  build: {
    target: 'es2022',
    outDir: 'static/build',
    emptyOutDir: true,
    assetsInlineLimit: 1024,
    sourcemap: false,
    // These libraries change infrequently. Cache their stable chunks across
    // UI changes and only fetch them with the relevant feature.
    rolldownOptions: {
      output: {
        codeSplitting: {
          includeDependenciesRecursively: false,
          groups: [
            { name: 'xterm', test: /node_modules[\\/]@xterm[\\/]xterm[\\/]/ },
            { name: 'codemirror-core', includeDependenciesRecursively: true, test: /node_modules[\\/](?:@codemirror[\\/](?:view|state)|@marijn[\\/]find-cluster-break|w3c-keyname|style-mod)[\\/]/ },
          ],
        },
      },
    },
  },
  server: { host: '127.0.0.1' },
})
