import { defineConfig } from "vitest/config";

// Separate from vite.config.ts on purpose: Vitest ships its own Vite copy, and
// sharing one config file makes the two plugin types collide.
export default defineConfig({
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: ["./src/test-setup.ts"],
    include: ["src/**/*.test.{ts,tsx}"],
  },
});
