import { storageConformance } from "@dholliday3/open-connect-storage-conformance";
import { memoryStorage } from "../src/storage.js";

storageConformance("memory", async () => memoryStorage());
