import { Buffer } from "node:buffer";
/** Hashes of every `k`-byte window of `buf`; a body shorter than `k` is a single shingle. */
export declare function shingleSet(buf: Buffer, k?: number): Set<number>;
/** Jaccard index of two shingle sets: 1 when both are empty, 0 when only one is. */
export declare function jaccard(a: Set<number>, b: Set<number>): number;
