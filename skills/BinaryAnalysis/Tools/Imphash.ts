#!/usr/bin/env bun
/**
 * Imphash.ts - Import Table Hash Calculator for PE Files
 *
 * Computes the import hash (imphash) of a PE executable for malware
 * classification and threat intelligence.
 *
 * Imphash is calculated by:
 * 1. Parsing the PE import directory
 * 2. Extracting library.function pairs (lowercase, no extension)
 * 3. Sorting and concatenating with commas
 * 4. Computing MD5 hash of the result
 *
 * Usage:
 *   bun ~/.claude/skills/BinaryAnalysis/Tools/Imphash.ts <file> [options]
 *
 * Options:
 *   --json     Output as JSON
 *   --verbose  Show import table details
 *   --help     Show help
 *
 * @author PAI System
 * @version 1.0.0
 */

import { existsSync, readFileSync } from "fs";
import { basename } from "path";
import { createHash } from "crypto";

// ANSI colors
const c = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  red: "\x1b[31m",
  green: "\x1b[32m",
  yellow: "\x1b[33m",
  blue: "\x1b[34m",
  cyan: "\x1b[36m",
  gray: "\x1b[90m",
  magenta: "\x1b[35m",
};

interface ImportEntry {
  library: string;
  function: string;
  ordinal?: number;
}

interface ImphashResult {
  file: {
    name: string;
    size: number;
    format: string;
    arch: string;
  };
  imphash: string;
  importCount: number;
  libraryCount: number;
  imports?: ImportEntry[];
}

function printHelp() {
  console.log(`
${c.bold}${c.cyan}Import Hash Calculator (imphash)${c.reset}

${c.bold}Usage:${c.reset}
  bun Imphash.ts <file> [options]

${c.bold}Options:${c.reset}
  --json     Output as JSON
  --verbose  Show full import table
  --help     Show this help

${c.bold}What is Imphash?${c.reset}
  Import hash is a fingerprint of a PE executable based on its
  import table. Malware families often share the same imphash,
  making it useful for:

  - Malware classification and family detection
  - Threat intelligence correlation
  - IOC (Indicator of Compromise) generation
  - Similar sample hunting

${c.bold}Examples:${c.reset}
  bun Imphash.ts malware.exe
  bun Imphash.ts sample.dll --json
  bun Imphash.ts suspicious.exe --verbose
`);
}

// PE Header Constants
const IMAGE_DOS_SIGNATURE = 0x5a4d; // MZ
const IMAGE_NT_SIGNATURE = 0x00004550; // PE\0\0
const IMAGE_FILE_MACHINE_I386 = 0x014c;
const IMAGE_FILE_MACHINE_AMD64 = 0x8664;
const IMAGE_DIRECTORY_ENTRY_IMPORT = 1;

class PEParser {
  private buffer: Buffer;
  private is64bit: boolean = false;

  constructor(filepath: string) {
    this.buffer = readFileSync(filepath);
  }

  private readUInt16(offset: number): number {
    return this.buffer.readUInt16LE(offset);
  }

  private readUInt32(offset: number): number {
    return this.buffer.readUInt32LE(offset);
  }

  private readUInt64(offset: number): bigint {
    return this.buffer.readBigUInt64LE(offset);
  }

  private readString(offset: number, maxLen: number = 256): string {
    let str = "";
    for (let i = 0; i < maxLen; i++) {
      const byte = this.buffer[offset + i];
      if (byte === 0 || byte === undefined) break;
      str += String.fromCharCode(byte);
    }
    return str;
  }

  private rvaToOffset(rva: number, sections: SectionHeader[]): number {
    // Find section containing RVA
    for (const section of sections) {
      if (rva >= section.virtualAddress && rva < section.virtualAddress + section.virtualSize) {
        return rva - section.virtualAddress + section.rawDataPointer;
      }
    }
    return rva; // Fallback
  }

  parse(): { imports: ImportEntry[]; arch: string } | null {
    // Check DOS header
    if (this.readUInt16(0) !== IMAGE_DOS_SIGNATURE) {
      return null;
    }

    // Get PE header offset
    const peOffset = this.readUInt32(0x3c);

    // Check PE signature
    if (this.readUInt32(peOffset) !== IMAGE_NT_SIGNATURE) {
      return null;
    }

    // Parse COFF header
    const coffOffset = peOffset + 4;
    const machine = this.readUInt16(coffOffset);
    const numberOfSections = this.readUInt16(coffOffset + 2);

    let arch = "unknown";
    if (machine === IMAGE_FILE_MACHINE_I386) {
      this.is64bit = false;
      arch = "x86";
    } else if (machine === IMAGE_FILE_MACHINE_AMD64) {
      this.is64bit = true;
      arch = "x64";
    }

    // Optional header offset
    const optionalHeaderOffset = coffOffset + 20;

    // Get import directory RVA and size
    const dataDirectoryOffset = optionalHeaderOffset + (this.is64bit ? 112 : 96);
    const importRVA = this.readUInt32(dataDirectoryOffset + IMAGE_DIRECTORY_ENTRY_IMPORT * 8);
    const importSize = this.readUInt32(dataDirectoryOffset + IMAGE_DIRECTORY_ENTRY_IMPORT * 8 + 4);

    if (importRVA === 0) {
      return { imports: [], arch };
    }

    // Parse section headers
    const sectionHeaderOffset = optionalHeaderOffset + (this.is64bit ? 240 : 224);
    const sections: SectionHeader[] = [];

    for (let i = 0; i < numberOfSections; i++) {
      const sectionOffset = sectionHeaderOffset + i * 40;
      sections.push({
        name: this.readString(sectionOffset, 8),
        virtualSize: this.readUInt32(sectionOffset + 8),
        virtualAddress: this.readUInt32(sectionOffset + 12),
        rawDataSize: this.readUInt32(sectionOffset + 16),
        rawDataPointer: this.readUInt32(sectionOffset + 20),
      });
    }

    // Parse import directory
    const importOffset = this.rvaToOffset(importRVA, sections);
    const imports: ImportEntry[] = [];

    let descriptorOffset = importOffset;
    while (true) {
      const originalFirstThunk = this.readUInt32(descriptorOffset);
      const nameRVA = this.readUInt32(descriptorOffset + 12);
      const firstThunk = this.readUInt32(descriptorOffset + 16);

      // End of import descriptors
      if (nameRVA === 0) break;

      // Get DLL name
      const nameOffset = this.rvaToOffset(nameRVA, sections);
      let dllName = this.readString(nameOffset).toLowerCase();

      // Remove extension for imphash calculation
      if (dllName.endsWith(".dll")) {
        dllName = dllName.slice(0, -4);
      } else if (dllName.endsWith(".ocx")) {
        dllName = dllName.slice(0, -4);
      } else if (dllName.endsWith(".sys")) {
        dllName = dllName.slice(0, -4);
      }

      // Parse imported functions
      const thunkRVA = originalFirstThunk || firstThunk;
      if (thunkRVA === 0) {
        descriptorOffset += 20;
        continue;
      }

      let thunkOffset = this.rvaToOffset(thunkRVA, sections);
      const thunkSize = this.is64bit ? 8 : 4;

      while (true) {
        const thunkData = this.is64bit
          ? Number(this.readUInt64(thunkOffset) & BigInt(0x7fffffffffffffff))
          : this.readUInt32(thunkOffset);

        if (thunkData === 0) break;

        // Check if import by ordinal
        const isOrdinal = this.is64bit
          ? (this.readUInt64(thunkOffset) & BigInt(0x8000000000000000)) !== BigInt(0)
          : (this.readUInt32(thunkOffset) & 0x80000000) !== 0;

        if (isOrdinal) {
          const ordinal = thunkData & 0xffff;
          imports.push({
            library: dllName,
            function: `ord${ordinal}`,
            ordinal,
          });
        } else {
          // Import by name - skip hint (2 bytes)
          const hintNameOffset = this.rvaToOffset(thunkData, sections);
          const funcName = this.readString(hintNameOffset + 2).toLowerCase();
          imports.push({
            library: dllName,
            function: funcName,
          });
        }

        thunkOffset += thunkSize;
      }

      descriptorOffset += 20;
    }

    return { imports, arch };
  }
}

interface SectionHeader {
  name: string;
  virtualSize: number;
  virtualAddress: number;
  rawDataSize: number;
  rawDataPointer: number;
}

function computeImphash(imports: ImportEntry[]): string {
  if (imports.length === 0) {
    return "";
  }

  // Build import strings: library.function
  const importStrings = imports.map((imp) => `${imp.library}.${imp.function}`);

  // Join with comma (no sorting - order matters for imphash)
  const importString = importStrings.join(",");

  // Compute MD5
  return createHash("md5").update(importString).digest("hex");
}

async function main() {
  const args = process.argv.slice(2);

  if (args.includes("--help") || args.length === 0) {
    printHelp();
    process.exit(0);
  }

  const filepath = args.find((a) => !a.startsWith("--"));
  const jsonOutput = args.includes("--json");
  const verbose = args.includes("--verbose");

  if (!filepath) {
    console.error(`${c.red}Error: No file specified${c.reset}`);
    process.exit(1);
  }

  if (!existsSync(filepath)) {
    console.error(`${c.red}Error: File not found: ${filepath}${c.reset}`);
    process.exit(1);
  }

  // Check if PE file
  const buffer = readFileSync(filepath);
  if (buffer.length < 2 || buffer.readUInt16LE(0) !== IMAGE_DOS_SIGNATURE) {
    console.error(`${c.red}Error: Not a valid PE file${c.reset}`);
    process.exit(1);
  }

  const parser = new PEParser(filepath);
  const parseResult = parser.parse();

  if (!parseResult) {
    console.error(`${c.red}Error: Failed to parse PE file${c.reset}`);
    process.exit(1);
  }

  const { imports, arch } = parseResult;
  const imphash = computeImphash(imports);

  // Count unique libraries
  const uniqueLibraries = new Set(imports.map((i) => i.library));

  const stat = Bun.file(filepath);
  const result: ImphashResult = {
    file: {
      name: basename(filepath),
      size: stat.size,
      format: "PE",
      arch,
    },
    imphash: imphash || "(no imports)",
    importCount: imports.length,
    libraryCount: uniqueLibraries.size,
  };

  if (verbose) {
    result.imports = imports;
  }

  if (jsonOutput) {
    console.log(JSON.stringify(result, null, 2));
    process.exit(0);
  }

  // Pretty output
  console.log(`
${c.bold}${c.cyan}╔══════════════════════════════════════════════════════════════════╗${c.reset}
${c.bold}${c.cyan}║                     IMPORT HASH (IMPHASH)                        ║${c.reset}
${c.bold}${c.cyan}╚══════════════════════════════════════════════════════════════════╝${c.reset}

${c.bold}File:${c.reset}       ${result.file.name}
${c.bold}Size:${c.reset}       ${(result.file.size / 1024).toFixed(2)} KB
${c.bold}Format:${c.reset}     ${result.file.format} (${result.file.arch})

${c.bold}═══════════════════════════════════════════════════════════════════${c.reset}

  ${c.bold}${c.magenta}IMPHASH:${c.reset} ${c.bold}${imphash || "(no imports)"}${c.reset}

${c.bold}═══════════════════════════════════════════════════════════════════${c.reset}

${c.bold}Statistics:${c.reset}
  ${c.cyan}Libraries:${c.reset}  ${uniqueLibraries.size}
  ${c.cyan}Functions:${c.reset}  ${imports.length}
`);

  if (verbose && imports.length > 0) {
    console.log(`${c.bold}Import Table:${c.reset}`);

    // Group by library
    const byLibrary = new Map<string, string[]>();
    for (const imp of imports) {
      const funcs = byLibrary.get(imp.library) || [];
      funcs.push(imp.function);
      byLibrary.set(imp.library, funcs);
    }

    for (const [lib, funcs] of byLibrary) {
      console.log(`\n  ${c.yellow}${lib}${c.reset} (${funcs.length} functions)`);
      for (const func of funcs.slice(0, 10)) {
        console.log(`    ${c.gray}├─${c.reset} ${func}`);
      }
      if (funcs.length > 10) {
        console.log(`    ${c.gray}└─ ... and ${funcs.length - 10} more${c.reset}`);
      }
    }
    console.log();
  }

  // Usage suggestions
  console.log(`${c.bold}Usage:${c.reset}
  ${c.gray}• Search VirusTotal:${c.reset} imphash:${imphash}
  ${c.gray}• YARA rule:${c.reset}        pe.imphash() == "${imphash}"
  ${c.gray}• Similarity:${c.reset}       Same imphash often indicates same malware family
`);
}

main().catch((err) => {
  console.error(`${c.red}Error: ${err.message}${c.reset}`);
  process.exit(1);
});
