<script lang="ts">
	import { invalidateAll } from '$app/navigation';
	import { isHttpError } from '@sveltejs/kit';
	import RecordForm from '#lib/components/RecordForm.svelte';
	import type { DnsRecord, RecordInput } from '#lib/types.ts';
	import { changeRecord } from '#lib/walnut.ts';

	let { zone, records }: { zone: string; records: DnsRecord[] } = $props();

	/** The id of the record being edited, or `'new'`. */
	let editing = $state<string | null>(null);
	let pending = $state(false);
	let message = $state('');

	function edit(id: string | null) {
		editing = id;
		message = '';
	}

	async function apply(change: { remove?: string; add?: RecordInput }) {
		pending = true;
		message = '';
		try {
			await changeRecord(fetch, zone, change);
			await invalidateAll();
			editing = null;
		} catch (cause) {
			message = isHttpError(cause) ? cause.body.message : 'Unable to save the record';
		} finally {
			pending = false;
		}
	}

	function remove(record: DnsRecord) {
		if (confirm(`Delete ${record.type} record for ${record.name}?\n\n${record.data}`)) {
			editing = null;
			apply({ remove: record.id });
		}
	}
</script>

<div class="mb-2 flex items-center justify-between gap-4">
	<h2 class="text-lg font-semibold">Records ({records.length})</h2>
	<button
		type="button"
		onclick={() => edit('new')}
		disabled={editing === 'new'}
		class="rounded-md border border-gray-300 bg-white px-3 py-1 text-sm font-medium hover:bg-gray-50 disabled:opacity-50"
	>
		Add record
	</button>
</div>

{#if message}
	<p role="alert" class="mb-2 rounded-md bg-red-50 px-3 py-2 text-sm text-red-800">{message}</p>
{/if}

{#if editing === 'new'}
	<div class="mb-3 rounded-lg border border-gray-200 bg-white p-4">
		<RecordForm {pending} onsave={(add) => apply({ add })} oncancel={() => edit(null)} />
	</div>
{/if}

<div class="overflow-x-auto rounded-lg border border-gray-200 bg-white">
	<table class="min-w-full divide-y divide-gray-200 text-sm">
		<thead class="bg-gray-50 text-left text-xs font-medium tracking-wide text-gray-500 uppercase">
			<tr>
				<th class="px-4 py-2">Name</th>
				<th class="px-4 py-2">TTL</th>
				<th class="px-4 py-2">Type</th>
				<th class="px-4 py-2">Data</th>
				<th class="px-4 py-2"><span class="sr-only">Actions</span></th>
			</tr>
		</thead>
		<tbody class="divide-y divide-gray-100 font-mono">
			{#each records as record (record.id)}
				<tr>
					{#if editing === record.id}
						<td colspan="5" class="px-4 py-3">
							<RecordForm
								{record}
								{pending}
								onsave={(add) => apply({ remove: record.id, add })}
								oncancel={() => edit(null)}
							/>
						</td>
					{:else}
						<td class="px-4 py-2">{record.name}</td>
						<td class="px-4 py-2">{record.ttl}</td>
						<td class="px-4 py-2">{record.type}</td>
						<td class="px-4 py-2 break-all">{record.data}</td>
						<td class="px-4 py-2 text-right font-sans whitespace-nowrap">
							{#if record.editable}
								<button
									type="button"
									onclick={() => edit(record.id)}
									class="text-blue-700 hover:underline">Edit</button
								>
							{/if}
							{#if record.type !== 'SOA'}
								<button
									type="button"
									onclick={() => remove(record)}
									disabled={pending}
									class="ml-3 text-red-700 hover:underline disabled:opacity-50">Delete</button
								>
							{/if}
						</td>
					{/if}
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

<p class="mt-2 text-xs text-gray-500">
	Records with the same name and type share one TTL. Saving a change bumps the zone's serial.
</p>
