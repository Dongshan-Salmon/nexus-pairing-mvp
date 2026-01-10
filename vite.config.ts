import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// https://vitejs.dev/config/
export default defineConfig({
  plugins: [react()],
  // 👇 改成你的 repo 名稱，前後都要有斜線
  base: '/nexus-pairing-mvp/', 
})