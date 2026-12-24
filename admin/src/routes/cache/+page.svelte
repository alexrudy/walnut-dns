<script lang="ts">
	import { invalidateAll } from '$app/navigation';
	import { isHttpError } from '@sveltejs/kit';
	import type { FlushScope } from '#lib/types.ts';
	import { flushCache } from '#lib/walnut.ts';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();

	let name = $state('');
	let subdomains = $state(true);
	let pending = $state(false);
	let message = $state('');
	let failed = $state(false);

	async function flush(scope: FlushScope) {
		pending = true;
		message = '';
		try {
			const flushed = await flushCache(fetch, scope);
			await invalidateAll();
			failed = false;
			message = `Removed ${flushed.answers} answers and ${flushed.delegations} delegations.`;
		} catch (cause) {
			failed = true;
			message = isHttpError(cause) ? cause.body.message : 'Unable to flush the cache';
		} finally {
			pending = false;
		}
	}

	function flushName(event: SubmitEvent) {
		event.preventDefault();
		flush({ scope: subdomains ? 'tree' : 'name', name });
	}

	function flushAll() {
		if (confirm('Flush the whole cache?')) flush({ scope: 'all' });
	}

	const panel =
		'overflow-x-auto rounded-lg border border-gray-200 bg-white dark:border-gray-800 dark:bg-gray-900';
	const head =
		'bg-gray-50 text-left text-xs font-medium tracking-wide text-gray-500 uppercase dark:bg-gray-800 dark:text-gray-400';
	const button =
		'rounded-md border border-gray-300 bg-white px-3 py-1 text-sm font-medium hover:bg-gray-50 disabled:opacity-50 dark:border-gray-700 dark:bg-gray-900 dark:hover:bg-gray-800';
	const link = 'text-red-700 hover:underline disabled:opacity-50 dark:text-red-400';
</script>

<svelte:head>
	<title>Cache · Walnut DNS</title>
</svelte:head>

<div class="mb-4 flex flex-wrap items-center gap-4">
	<h1 class="mr-auto text-2xl font-semibold">Cache</h1>
	<form method="GET" role="search" data-sveltekit-keepfocus>
		<input
			type="search"
			name="q"
			value={data.q}
			placeholder="Search names…"
			aria-label="Search the cache"
			oninput={(e) => e.currentTarget.form?.requestSubmit()}
			class="w-64 rounded-md border-gray-300 text-sm dark:border-gray-700"
		/>
	</form>
	<button type="button" onclick={() => invalidateAll()} class={button}>Refresh</button>
</div>

<form
	onsubmit={flushName}
	aria-label="Flush"
	class="mb-4 flex flex-wrap items-center gap-3 text-sm"
>
	<input
		bind:value={name}
		required
		placeholder="example.com"
		aria-label="Name to flush"
		class="w-64 rounded-md border-gray-300 font-mono text-sm dark:border-gray-700"
	/>
	<label class="flex items-center gap-2">
		<input
			type="checkbox"
			bind:checked={subdomains}
			class="rounded border-gray-300 dark:border-gray-700"
		/>
		and subdomains
	</label>
	<button type="submit" disabled={pending} class={button}>Flush name</button>
	<button type="button" onclick={flushAll} disabled={pending} class="ml-auto {button}">
		Flush everything
	</button>
</form>

{#if message}
	<p role={failed ? 'alert' : 'status'} class="mb-4 text-sm" class:text-red-700={failed}>
		{message}
	</p>
{/if}

<h2 class="mb-2 text-lg font-semibold">Answers ({data.answers.total})</h2>
<div class={panel}>
	<table
		aria-label="Answers"
		class="min-w-full divide-y divide-gray-200 text-sm dark:divide-gray-800"
	>
		<thead class={head}>
			<tr>
				<th class="px-4 py-2">Name</th>
				<th class="px-4 py-2">Type</th>
				<th class="px-4 py-2">Result</th>
				<th class="px-4 py-2">Data</th>
				<th class="px-4 py-2">Expires in</th>
				<th class="px-4 py-2">Last asked</th>
				<th class="px-4 py-2"><span class="sr-only">Actions</span></th>
			</tr>
		</thead>
		<tbody class="divide-y divide-gray-100 dark:divide-gray-800">
			{#each data.answers.entries as answer (answer.id)}
				<tr>
					<td class="px-4 py-2 font-mono break-all">{answer.name}</td>
					<td class="px-4 py-2">{answer.type}</td>
					<td class="px-4 py-2">{answer.result}</td>
					<td class="px-4 py-2 font-mono break-all">
						{#each answer.data as line, index (index)}
							<div>{line}</div>
						{/each}
					</td>
					<td class="px-4 py-2 whitespace-nowrap">{answer.ttl} s</td>
					<td class="px-4 py-2 whitespace-nowrap">{answer.idle} s ago</td>
					<td class="px-4 py-2 text-right">
						<button
							type="button"
							onclick={() => flush({ scope: 'name', name: answer.name })}
							disabled={pending}
							aria-label="Flush {answer.name}"
							class={link}>Flush</button
						>
					</td>
				</tr>
			{:else}
				<tr><td colspan="7" class="px-4 py-6 text-center text-gray-500">No cached answers.</td></tr>
			{/each}
		</tbody>
	</table>
</div>

<h2 class="mt-6 mb-2 text-lg font-semibold">Delegations ({data.delegations.total})</h2>
<div class={panel}>
	<table
		aria-label="Delegations"
		class="min-w-full divide-y divide-gray-200 text-sm dark:divide-gray-800"
	>
		<thead class={head}>
			<tr>
				<th class="px-4 py-2">Zone</th>
				<th class="px-4 py-2">Nameservers</th>
				<th class="px-4 py-2">Expires in</th>
				<th class="px-4 py-2"><span class="sr-only">Actions</span></th>
			</tr>
		</thead>
		<tbody class="divide-y divide-gray-100 dark:divide-gray-800">
			{#each data.delegations.entries as delegation (delegation.zone)}
				<tr class="align-top">
					<td class="px-4 py-2 font-mono">{delegation.zone}</td>
					<td class="px-4 py-2">
						<details>
							<summary>{delegation.servers.length} addresses or names</summary>
							<ul class="font-mono">
								{#each delegation.servers as server, index (index)}
									<li>{server.name} {server.address ?? '(no address)'}</li>
								{/each}
							</ul>
						</details>
					</td>
					<td class="px-4 py-2 whitespace-nowrap">{delegation.ttl} s</td>
					<td class="px-4 py-2 text-right">
						<!-- The root hints are always kept. -->
						{#if delegation.zone !== '.'}
							<button
								type="button"
								onclick={() => flush({ scope: 'name', name: delegation.zone })}
								disabled={pending}
								aria-label="Flush {delegation.zone}"
								class={link}>Flush</button
							>
						{/if}
					</td>
				</tr>
			{:else}
				<tr><td colspan="4" class="px-4 py-6 text-center text-gray-500">No delegations.</td></tr>
			{/each}
		</tbody>
	</table>
</div>

<p class="mt-2 text-xs text-gray-500 dark:text-gray-400">
	Each table shows at most 200 entries; search to narrow them.
</p>
