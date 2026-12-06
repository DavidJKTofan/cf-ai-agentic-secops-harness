// Vite bundles `?raw` imports as strings (used for LESSONS.md).
declare module "*.md?raw" {
	const text: string;
	export default text;
}
