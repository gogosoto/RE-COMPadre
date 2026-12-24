export function add(a, b) { return a + b; }
export function total(items) { return items.reduce((sum, item) => add(sum, item.price), 0); }
export function neverUsed() { return "never used"; }
