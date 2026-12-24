<script lang="ts">
	import './layout.css';
	import { resolve } from '$app/paths';
	import favicon from '#lib/assets/favicon.svg';
	import type { LayoutProps } from './$types';

	let { children }: LayoutProps = $props();
</script>

<svelte:head>
	<link rel="icon" href={favicon} />
</svelte:head>

<header class="border-b border-gray-200 bg-white dark:border-gray-800 dark:bg-gray-900">
	<div class="mx-auto max-w-5xl px-4 py-3">
		<nav class="flex items-baseline gap-6">
			<a href={resolve('/')} class="mr-auto text-lg font-semibold">🌳 Walnut DNS</a>
			<a href={resolve('/')} class="text-sm hover:underline">Zones</a>
			<a href={resolve('/cache')} class="text-sm hover:underline">Cache</a>
		</nav>
	</div>
</header>

<main class="mx-auto max-w-5xl px-4 py-6">
	{@render children()}
</main>
