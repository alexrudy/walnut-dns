<script lang="ts">
	import { resolve } from '$app/paths';
	import StatusBadge from '#lib/components/StatusBadge.svelte';
	import ToggleStatusForm from '#lib/components/ToggleStatusForm.svelte';
	import { formatRData } from '#lib/rdata.ts';
	import type { PageProps } from './$types';

	let { data }: PageProps = $props();
	let zone = $derived(data.zone);
</script>

<svelte:head>
	<title>{zone.name} · Walnut DNS</title>
</svelte:head>

<p class="mb-2 text-sm">
	<a href={resolve('/')} class="text-blue-700 hover:underline">← All zones</a>
</p>

<div class="mb-4 flex items-center justify-between gap-4">
	<div class="flex items-center gap-3">
		<h1 class="font-mono text-2xl font-semibold">{zone.name}</h1>
		<StatusBadge status={zone.status} />
	</div>
	<ToggleStatusForm id={zone.id} status={zone.status} />
</div>

<dl
	class="mb-6 grid grid-cols-2 gap-4 rounded-lg border border-gray-200 bg-white p-4 text-sm sm:grid-cols-4"
>
	<div>
		<dt class="text-gray-500">Type</dt>
		<dd>{zone.zone_type}</dd>
	</div>
	<div>
		<dt class="text-gray-500">Class</dt>
		<dd>{zone.dns_class}</dd>
	</div>
	<div>
		<dt class="text-gray-500">Origin</dt>
		<dd class="font-mono">{zone.origin}</dd>
	</div>
	<div>
		<dt class="text-gray-500">AXFR</dt>
		<dd>{zone.allow_axfr ? 'Allowed' : 'Not allowed'}</dd>
	</div>
</dl>

<h2 class="mb-2 text-lg font-semibold">Records ({zone.records.length})</h2>

<div class="overflow-x-auto rounded-lg border border-gray-200 bg-white">
	<table class="min-w-full divide-y divide-gray-200 text-sm">
		<thead class="bg-gray-50 text-left text-xs font-medium tracking-wide text-gray-500 uppercase">
			<tr>
				<th class="px-4 py-2">Name</th>
				<th class="px-4 py-2">TTL</th>
				<th class="px-4 py-2">Class</th>
				<th class="px-4 py-2">Type</th>
				<th class="px-4 py-2">Data</th>
			</tr>
		</thead>
		<tbody class="divide-y divide-gray-100 font-mono">
			{#each zone.records as record, i (i)}
				<tr>
					<td class="px-4 py-2">{record.name}</td>
					<td class="px-4 py-2">{record.ttl}</td>
					<td class="px-4 py-2">{record.dns_class}</td>
					<td class="px-4 py-2">{record.type}</td>
					<td class="px-4 py-2 break-all">{formatRData(record)}</td>
				</tr>
			{:else}
				<tr>
					<td colspan="5" class="px-4 py-6 text-center font-sans text-gray-500">
						This zone has no records.
					</td>
				</tr>
			{/each}
		</tbody>
	</table>
</div>
