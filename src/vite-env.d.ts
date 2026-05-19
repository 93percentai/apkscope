/// <reference types="vite/client" />

declare module "*.yar?raw" {
  const text: string;
  export default text;
}
