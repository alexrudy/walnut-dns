<script lang="ts">
	import { invalidateAll } from '$app/navigation';
	import { isHttpError } from '@sveltejs/kit';
	import RecordForm from '#lib/components/RecordForm.svelte';
	import { groupByType } from '#lib/group.ts';
	import type { DnsRecord, RecordInput } from '#lib/types.ts';
	import { changeRecord } from '#lib/walnut.ts';

	let { zone, records }: { zone: string; records: DnsRecord[] } = $props();

	let groups = $derived(groupByType(records));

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
		class="rounded-md border border-gray-300 bg-white px-3 py-1 text-sm font-medium hover:bg-gray-50 disabled:opacity-50 dark:border-gray-700 dark:bg-gray-900 dark:hover:bg-gray-800"
	>
		Add record
	</button>
</div>

{#if message}
	<p
		role="alert"
		class="mb-2 rounded-md bg-red-50 px-3 py-2 text-sm text-red-800 dark:bg-red-950 dark:text-red-300"
	>
		{message}
	</p>
{/if}

{#if editing === 'new'}
	<div
		class="mb-3 rounded-lg border border-gray-200 bg-white p-4 dark:border-gray-800 dark:bg-gray-900"
	>
		<RecordForm {pending} onsave={(add) => apply({ add })} oncancel={() => edit(null)} />
	</div>
{/if}

<div
	class="overflow-x-auto rounded-lg border border-gray-200 bg-white dark:border-gray-800 dark:bg-gray-900"
>
	<table class="min-w-full divide-y divide-gray-200 text-sm dark:divide-gray-800">
		<thead
			class="bg-gray-50 text-left text-xs font-medium tracking-wide text-gray-500 uppercase dark:bg-gray-800 dark:text-gray-400"
		>
			<tr>
				<th class="px-4 py-2">Name</th>
				<th class="px-4 py-2">TTL</th>
				<th class="px-4 py-2">Data</th>
				<th class="px-4 py-2"><span class="sr-only">Actions</span></th>
			</tr>
		</thead>
		{#each groups as group (group.type)}
			<tbody
				class="divide-y divide-gray-100 border-t border-gray-200 font-mono dark:divide-gray-800 dark:border-gray-800"
			>
				<tr class="bg-gray-50 dark:bg-gray-800">
					<th colspan="4" scope="rowgroup" class="px-4 py-1 text-left font-sans font-semibold">
						{group.type}
						<span class="ml-1 font-normal text-gray-500 dark:text-gray-400"
							>{group.records.length}</span
						>
					</th>
				</tr>
				{#each group.records as record (record.id)}
					<tr>
						{#if editing === record.id}
							<td colspan="4" class="px-4 py-3">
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
							<td class="px-4 py-2 break-all">{record.data}</td>
							<td class="px-4 py-2 text-right font-sans whitespace-nowrap">
								{#if record.editable}
									<button
										type="button"
										onclick={() => edit(record.id)}
										class="text-blue-700 hover:underline dark:text-blue-400">Edit</button
									>
								{/if}
								{#if record.type !== 'SOA' && !record.generated}
									<button
										type="button"
										onclick={() => remove(record)}
										disabled={pending}
										class="ml-3 text-red-700 hover:underline disabled:opacity-50 dark:text-red-400"
										>Delete</button
									>
								{/if}
							</td>
						{/if}
					</tr>
				{/each}
			</tbody>
		{:else}
			<tbody>
				<tr>
					<td colspan="4" class="px-4 py-6 text-center text-gray-500 dark:text-gray-400">
						This zone has no records.
					</td>
				</tr>
			</tbody>
		{/each}
	</table>
</div>

<p class="mt-2 text-xs text-gray-500 dark:text-gray-400">
	Records with the same name and type share one TTL. Saving a change bumps the zone's serial.
</p>
