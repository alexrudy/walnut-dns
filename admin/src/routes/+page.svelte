<script lang="ts">
	import { resolve } from '$app/paths';
	import NewZoneForm from '#lib/components/NewZoneForm.svelte';
	import StatusBadge from '#lib/components/StatusBadge.svelte';
	import ToggleStatusForm from '#lib/components/ToggleStatusForm.svelte';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();

	let creating = $state(false);
</script>

<svelte:head>
	<title>Zones · Walnut DNS</title>
</svelte:head>

<div class="mb-4 flex items-center justify-between gap-4">
	<h1 class="mr-auto text-2xl font-semibold">Zones</h1>

	<!-- A GET form, so the search lives in the URL. -->
	<form method="GET" role="search" data-sveltekit-keepfocus>
		<input
			type="search"
			name="q"
			value={data.q}
			placeholder="Search zones…"
			aria-label="Search zones"
			oninput={(e) => e.currentTarget.form?.requestSubmit()}
			class="w-64 rounded-md border-gray-300 text-sm dark:border-gray-700"
		/>
	</form>
	<button
		type="button"
		onclick={() => (creating = true)}
		disabled={creating}
		class="rounded-md border border-gray-300 bg-white px-3 py-2 text-sm font-medium hover:bg-gray-50 disabled:opacity-50 dark:border-gray-700 dark:bg-gray-900 dark:hover:bg-gray-800"
	>
		New zone
	</button>
</div>

{#if creating}
	<NewZoneForm oncancel={() => (creating = false)} />
{/if}

<div
	class="overflow-hidden rounded-lg border border-gray-200 bg-white dark:border-gray-800 dark:bg-gray-900"
>
	<table class="min-w-full divide-y divide-gray-200 text-sm dark:divide-gray-800">
		<thead
			class="bg-gray-50 text-left text-xs font-medium tracking-wide text-gray-500 uppercase dark:bg-gray-800 dark:text-gray-400"
		>
			<tr>
				<th class="px-4 py-2">Name</th>
				<th class="px-4 py-2">Type</th>
				<th class="px-4 py-2">Class</th>
				<th class="px-4 py-2">Status</th>
				<th class="px-4 py-2"><span class="sr-only">Actions</span></th>
			</tr>
		</thead>
		<tbody class="divide-y divide-gray-100 dark:divide-gray-800">
			{#each data.zones as zone (zone.id)}
				<tr>
					<td class="px-4 py-2 font-mono">
						<a
							href={resolve('/zone/[zone]', { zone: zone.id })}
							class="text-blue-700 hover:underline dark:text-blue-400">{zone.name}</a
						>
					</td>
					<td class="px-4 py-2">{zone.zone_type}</td>
					<td class="px-4 py-2">{zone.dns_class}</td>
					<td class="px-4 py-2"><StatusBadge status={zone.status} /></td>
					<td class="px-4 py-2 text-right">
						<ToggleStatusForm id={zone.id} status={zone.status} />
					</td>
				</tr>
			{:else}
				<tr>
					<td colspan="5" class="px-4 py-6 text-center text-gray-500 dark:text-gray-400">
						{data.q ? `No zones match “${data.q}”.` : 'No zones.'}
					</td>
				</tr>
			{/each}
		</tbody>
	</table>
</div>

<p class="mt-2 text-xs text-gray-500 dark:text-gray-400">
	Showing {data.zones.length} of {data.total} zones
</p>
