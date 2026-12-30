<script lang="ts">
	import { goto } from '$app/navigation';
	import { resolve } from '$app/paths';
	import { isHttpError } from '@sveltejs/kit';
	import { tick } from 'svelte';
	import type { ZoneType } from '#lib/types.ts';
	import { createZone } from '#lib/walnut.ts';

	let { oncancel }: { oncancel: () => void } = $props();

	let name = $state('');
	let zoneType = $state<ZoneType>('Primary');
	// Each row has an id, so that removing one leaves the others' inputs alone.
	let nextId = 1;
	let nameservers = $state([{ id: 0, name: '' }]);
	let inputs: Record<number, HTMLInputElement> = {};
	let email = $state('');
	let pending = $state(false);
	let message = $state('');

	async function addNameserver() {
		const id = nextId++;
		nameservers.push({ id, name: '' });
		await tick();
		inputs[id]?.focus();
	}

	async function create(event: SubmitEvent) {
		event.preventDefault();
		pending = true;
		message = '';
		try {
			const zone = await createZone(fetch, {
				name,
				zone_type: zoneType,
				nameservers: nameservers.map((server) => server.name.trim()),
				admin_email: email.trim() || undefined
			});
			await goto(resolve('/zone/[zone]', { zone: zone.id }));
		} catch (cause) {
			message = isHttpError(cause) ? cause.body.message : 'Unable to create the zone';
		} finally {
			pending = false;
		}
	}
</script>

<form
	onsubmit={create}
	aria-label="New zone"
	class="mb-4 rounded-lg border border-gray-200 bg-white p-4 text-sm dark:border-gray-800 dark:bg-gray-900"
>
	<div class="flex flex-wrap items-end gap-3">
		<label>
			<span class="block text-xs text-gray-500 dark:text-gray-400">Name</span>
			<input
				bind:value={name}
				required
				placeholder="example.com"
				class="w-56 rounded-md border-gray-300 font-mono text-sm dark:border-gray-700"
			/>
		</label>
		<label>
			<span class="block text-xs text-gray-500 dark:text-gray-400">Type</span>
			<select bind:value={zoneType} class="rounded-md border-gray-300 text-sm dark:border-gray-700">
				<option>Primary</option>
				<option>Secondary</option>
				<option>External</option>
			</select>
		</label>
		<label>
			<span class="block text-xs text-gray-500 dark:text-gray-400">Admin email (optional)</span>
			<input
				type="email"
				bind:value={email}
				placeholder="hostmaster@example.com"
				class="w-64 rounded-md border-gray-300 text-sm dark:border-gray-700"
			/>
		</label>
	</div>
	<fieldset class="mt-4">
		<legend class="text-xs text-gray-500 dark:text-gray-400">Nameservers</legend>
		<ul class="space-y-2">
			{#each nameservers as server, index (server.id)}
				<li class="flex items-center gap-3">
					<input
						bind:this={inputs[server.id]}
						bind:value={server.name}
						required
						pattern="\s*\S+\s*"
						title="A single name, without spaces"
						aria-label="Nameserver {index + 1}"
						placeholder="ns{index + 1}.example.net."
						class="w-80 rounded-md border-gray-300 font-mono text-sm dark:border-gray-700"
					/>
					{#if index === 0}
						<span class="text-xs text-gray-500 dark:text-gray-400">Primary</span>
					{:else}
						<button
							type="button"
							onclick={() => nameservers.splice(index, 1)}
							aria-label="Remove nameserver {index + 1}"
							class="text-red-700 hover:underline dark:text-red-400">Remove</button
						>
					{/if}
				</li>
			{/each}
		</ul>
		<button
			type="button"
			onclick={addNameserver}
			class="mt-2 text-blue-700 hover:underline dark:text-blue-400">Add nameserver</button
		>
	</fieldset>
	<p class="mt-2 text-xs text-gray-500 dark:text-gray-400">
		End a nameserver with a dot if it's a full name; otherwise it's inside the new zone, and you'll
		need to add its address records.
	</p>
	<div class="mt-4 flex gap-3">
		<button
			type="submit"
			disabled={pending}
			class="rounded-md bg-blue-700 px-3 py-2 font-medium text-white hover:bg-blue-800 disabled:opacity-50"
		>
			Create zone
		</button>
		<button
			type="button"
			onclick={oncancel}
			class="rounded-md border border-gray-300 px-3 py-2 font-medium hover:bg-gray-50 dark:border-gray-700 dark:hover:bg-gray-800"
		>
			Cancel
		</button>
	</div>
	{#if message}
		<p role="alert" class="mt-2 text-red-700 dark:text-red-400">{message}</p>
	{/if}
</form>
