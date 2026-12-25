<script lang="ts">
	import type { ZoneStatus } from '#lib/types.ts';

	let { status }: { status: ZoneStatus } = $props();

	const styles: Record<ZoneStatus, string> = {
		Active: 'bg-green-100 dark:bg-green-950 text-green-800 dark:text-green-300',
		Inactive: 'bg-gray-200 dark:bg-gray-700 text-gray-700 dark:text-gray-300',
		External: 'bg-blue-100 dark:bg-blue-950 text-blue-800 dark:text-blue-300'
	};
</script>

<span class="inline-flex rounded-full px-2 py-0.5 text-xs font-medium {styles[status]}">
	{status}
</span>
