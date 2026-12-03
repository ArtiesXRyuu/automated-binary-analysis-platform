// Export bounded function and selected instruction observations from the current program.
// @category BinaryLab
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.block.CodeBlock;
import ghidra.program.model.block.CodeBlockIterator;
import ghidra.program.model.block.CodeBlockReference;
import ghidra.program.model.block.CodeBlockReferenceIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockSourceInfo;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.ExternalReference;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

public class ExportFunctions extends HeadlessScript {
    private static final int MAX_BODY_RANGES = 128;
    private static final int MAX_BLOCKS = 512;
    private static final int MAX_SELECTED_RANGES = 64;
    private static final int MAX_INSTRUCTIONS_PER_RANGE = 256;
    private static final int MAX_RECORD_BYTES = 64 * 1024;
    private static final Gson JSON = new GsonBuilder().serializeNulls().create();
    private int remainingBytes;
    private int functions;
    private int instructions;
    private boolean limited;
    private boolean cfgLimited;
    private int cfgBlocks;
    private int cfgEdges;
    private int cfgInstructions;
    private int references;
    private boolean referencesLimited;
    private final List<Function> cfgFunctions = new ArrayList<>();

    private static Map<String, Object> row(Object... fields) {
        Map<String, Object> result = new LinkedHashMap<>();
        for (int i = 0; i < fields.length; i += 2) {
            result.put((String) fields[i], fields[i + 1]);
        }
        return result;
    }

    private static String hex(Address address) {
        return "0x" + Long.toUnsignedString(address.getOffset(), 16);
    }

    private static String display(String text) {
        if (text == null || text.isEmpty() || text.length() > 128) {
            return null;
        }
        StringBuilder escaped = new StringBuilder();
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c < 32 || c > 126 || c == '\\') {
                escaped.append(String.format("\\u%04x", (int) c));
            } else {
                escaped.append(c);
            }
        }
        return escaped.toString();
    }

    private void write(OutputStream stream, Map<String, Object> value) throws Exception {
        monitor.checkCancelled();
        byte[] bytes = (JSON.toJson(value) + "\n").getBytes(StandardCharsets.UTF_8);
        if (bytes.length - 1 > MAX_RECORD_BYTES || bytes.length > remainingBytes) {
            throw new IllegalStateException("BINARYLAB_EXPORT_LIMIT");
        }
        stream.write(bytes);
        remainingBytes -= bytes.length;
    }

    private List<Map<String, Object>> mappings() throws Exception {
        List<Map<String, Object>> result = new ArrayList<>();
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            monitor.checkCancelled();
            if (!block.getStart().getAddressSpace().equals(currentProgram.getAddressFactory().getDefaultAddressSpace())
                    || block.isOverlay()) {
                continue;
            }
            for (MemoryBlockSourceInfo source : block.getSourceInfos()) {
                monitor.checkCancelled();
                if (result.size() >= MAX_BLOCKS) {
                    throw new IllegalStateException("BINARYLAB_MAPPING_LIMIT");
                }
                long size = source.getMaxAddress().subtract(source.getMinAddress()) + 1;
                Long offset = source.getFileBytes().isPresent()
                        ? Math.addExact(source.getFileBytes().get().getFileOffset(), source.getFileBytesOffset()) : null;
                result.add(row("start", hex(source.getMinAddress()), "size", size,
                        "execute", block.isExecute(), "offset", offset));
            }
        }
        return result;
    }

    private static Map<String, Object> location(Address value) {
        return value == null ? null : row("space", value.getAddressSpace().getName(), "value", hex(value));
    }

    private void exportFunctions(OutputStream stream, FunctionIterator iterator, int limit, boolean cfg) throws Exception {
        while (iterator.hasNext()) {
            monitor.checkCancelled();
            if (functions >= limit) {
                limited = true;
                return;
            }
            Function function = iterator.next();
            Address entry = function.getEntryPoint();
            List<Map<String, Object>> ranges = new ArrayList<>();
            for (AddressRange range : function.getBody().getAddressRanges()) {
                monitor.checkCancelled();
                if (ranges.size() >= MAX_BODY_RANGES) {
                    ranges = null;
                    limited = true;
                    break;
                }
                ranges.add(row("space", range.getAddressSpace().getName(),
                        "start", hex(range.getMinAddress()), "size", range.getLength()));
            }
            write(stream, row("kind", "function", "space", entry.getAddressSpace().getName(),
                    "entry", hex(entry), "name", display(function.getName()), "ranges", ranges,
                    "body_count", function.getBody().getNumAddresses(), "external", function.isExternal(),
                    "thunk", function.isThunk(), "source", function.getSymbol().getSource().name()));
            functions++;
            if (cfg && !function.isExternal() && ranges != null) {
                cfgFunctions.add(function);
            }
        }
    }

    private void exportInstructions(OutputStream stream, String[] args, int endIndex, int limit) throws Exception {
        for (int index = 4; index < endIndex; index++) {
            monitor.checkCancelled();
            String[] range = args[index].split(":", -1);
            long offset = Long.parseLong(range[0]);
            int size = Integer.parseInt(range[1]);
            if (offset < 0 || size < 1 || size > 4096) {
                throw new IllegalArgumentException("BINARYLAB_RANGE");
            }
            List<Address> addresses = currentProgram.getMemory().locateAddressesForFileOffset(offset).stream()
                    .filter(a -> a.getAddressSpace().equals(currentProgram.getAddressFactory().getDefaultAddressSpace()))
                    .filter(a -> currentProgram.getMemory().getBlock(a).isExecute()).toList();
            if (addresses.size() != 1) {
                continue;
            }
            Address start = addresses.getFirst();
            Address end = start.addNoWrap(size - 1);
            InstructionIterator iterator = currentProgram.getListing().getInstructions(new AddressSet(start, end), true);
            int count = 0;
            while (iterator.hasNext()) {
                monitor.checkCancelled();
                if (count == MAX_INSTRUCTIONS_PER_RANGE || instructions == limit) {
                    limited = true;
                    break;
                }
                Instruction ins = iterator.next();
                if (ins.getMaxAddress().compareTo(end) > 0) {
                    break;
                }
                write(stream, row("kind", "instruction", "range", index - 4,
                        "start", hex(ins.getAddress()), "size", ins.getLength(),
                        "mnemonic", ins.getMnemonicString(), "bytes", HexFormat.of().formatHex(ins.getBytes())));
                count++;
                instructions++;
            }
        }
    }

    private static String flowKind(FlowType flow) {
        if (flow.equals(RefType.FALL_THROUGH)) {
            return "fallthrough";
        }
        if (flow.isCall()) {
            return "call";
        }
        if (flow.isJump()) {
            return flow.isComputed() ? "indirect" : "branch";
        }
        return flow.isTerminal() ? "terminal" : "unknown";
    }

    private boolean edge(OutputStream stream, CodeBlock block, Address site, Address target,
                         Address reference, String kind, FlowType flow, int limit) throws Exception {
        if (cfgEdges + references == limit) {
            cfgLimited = true;
            return false;
        }
        write(stream, row("kind", "edge", "block", location(block.getFirstStartAddress()),
                "site", location(site), "target", location(target), "reference", location(reference),
                "flow", kind, "flow_type", flow.toString()));
        cfgEdges++;
        return true;
    }

    private boolean reference(OutputStream stream, CodeBlock block, Instruction instruction,
                              Reference ref, String category, int limit) throws Exception {
        if (cfgEdges + references == limit) {
            referencesLimited = true;
            return false;
        }
        RefType type = ref == null ? null : ref.getReferenceType();
        ExternalLocation external = ref instanceof ExternalReference link ? link.getExternalLocation() : null;
        write(stream, row("kind", "reference", "block", location(block.getFirstStartAddress()),
                "site", location(instruction.getAddress()), "size", instruction.getLength(),
                "bytes", HexFormat.of().formatHex(instruction.getBytes()),
                "flow", instruction.getFlowType().toString(),
                "mnemonic", instruction.getMnemonicString().toLowerCase(Locale.ROOT),
                "category", category, "type", type == null ? null : type.toString(),
                "target", ref == null ? null : location(ref.getToAddress()),
                "operand", ref == null ? null : (int) ref.getOperandIndex(),
                "read", type != null && type.isRead(), "write", type != null && type.isWrite(),
                "library", external == null ? null : display(external.getLibraryName()),
                "symbol", external == null ? null : display(external.getLabel())));
        references++;
        return true;
    }

    private void exportReferences(OutputStream stream, CodeBlock block, Instruction instruction, int limit)
            throws Exception {
        Address site = instruction.getAddress();
        FlowType flow = instruction.getFlowType();
        String mnemonic = instruction.getMnemonicString().toLowerCase(Locale.ROOT);
        boolean call = flow.isCall() && mnemonic.equals("call");
        boolean jump = flow.isJump() || mnemonic.equals("jmp") || mnemonic.equals("jmpf");
        boolean callReference = false;
        ReferenceIterator iterator = currentProgram.getReferenceManager().getReferenceIterator(site);
        while (iterator.hasNext()) {
            monitor.checkCancelled();
            Reference ref = iterator.next();
            if (!site.equals(ref.getFromAddress())) {
                break;
            }
            RefType type = ref.getReferenceType();
            String category;
            if (call && type.isCall()) {
                category = "call";
                callReference = true;
            } else if (type.isJump() || jump && type.isCall()) {
                category = "jump";
            } else {
                category = type.isData() ? "data" : "unknown";
            }
            if (!reference(stream, block, instruction, ref, category, limit)) {
                return;
            }
        }
        if (call && !callReference) {
            reference(stream, block, instruction, null, "call", limit);
        }
    }

    private void exportCfg(OutputStream stream, int blockLimit, int edgeLimit, int instructionLimit, boolean xrefs)
            throws Exception {
        BasicBlockModel model = new BasicBlockModel(currentProgram, true);
        for (Function function : cfgFunctions) {
            monitor.checkCancelled();
            CodeBlockIterator iterator = model.getCodeBlocksContaining(function.getBody(), monitor);
            while (iterator.hasNext()) {
                monitor.checkCancelled();
                if (cfgBlocks == blockLimit) {
                    cfgLimited = true;
                    return;
                }
                CodeBlock block = iterator.next();
                List<Map<String, Object>> ranges = new ArrayList<>();
                for (AddressRange range : block.getAddressRanges()) {
                    monitor.checkCancelled();
                    if (ranges.size() == MAX_BODY_RANGES) {
                        cfgLimited = true;
                        return;
                    }
                    ranges.add(row("space", range.getAddressSpace().getName(),
                            "start", hex(range.getMinAddress()), "size", range.getLength()));
                }
                Address[] starts = block.getStartAddresses();
                if (starts.length > MAX_BODY_RANGES) {
                    cfgLimited = true;
                    return;
                }
                List<Map<String, Object>> entries = new ArrayList<>();
                for (Address start : starts) {
                    entries.add(location(start));
                }
                write(stream, row("kind", "block", "function", location(function.getEntryPoint()),
                        "entry", location(block.getFirstStartAddress()), "entries", entries, "ranges", ranges));
                cfgBlocks++;
                Set<Address> jumpSites = new HashSet<>();
                Set<Address> fallthroughSites = new HashSet<>();
                CodeBlockReferenceIterator destinations = block.getDestinations(monitor);
                while (destinations.hasNext()) {
                    monitor.checkCancelled();
                    CodeBlockReference ref = destinations.next();
                    Address site = ref.getReferent();
                    Address target = ref.getDestinationAddress();
                    FlowType flow = ref.getFlowType();
                    if (!edge(stream, block, site, target, ref.getReference(), flowKind(flow), flow, edgeLimit)) {
                        return;
                    }
                    if (flow.isJump() && target != null) {
                        jumpSites.add(site);
                    }
                    if (flow.equals(RefType.FALL_THROUGH) && target != null) {
                        fallthroughSites.add(site);
                    }
                }
                InstructionIterator listing = currentProgram.getListing().getInstructions(block, true);
                while (listing.hasNext()) {
                    monitor.checkCancelled();
                    if (cfgInstructions == instructionLimit) {
                        cfgLimited = true;
                        return;
                    }
                    Instruction instruction = listing.next();
                    cfgInstructions++;
                    FlowType flow = instruction.getFlowType();
                    Address site = instruction.getAddress();
                    String kind = null;
                    if (flow.isTerminal() && !flow.isCall() && !flow.isJump()) {
                        kind = switch (instruction.getMnemonicString().toLowerCase(Locale.ROOT)) {
                            case "ret" -> "return";
                            case "ud2", "int", "int3", "into" -> "exceptional";
                            default -> "terminal";
                        };
                    } else if (flow.isJump() && !jumpSites.contains(site)) {
                        kind = flow.isComputed() ? "indirect" : "unknown";
                    }
                    if (kind != null && !edge(stream, block, site, null, null, kind, flow, edgeLimit)) {
                        return;
                    }
                    if (flow.isJump() && flow.hasFallthrough() && !fallthroughSites.contains(site)
                            && !edge(stream, block, site, null, null, "unknown", RefType.FALL_THROUGH, edgeLimit)) {
                        return;
                    }
                    if (xrefs && !referencesLimited
                            && function.getBody().contains(instruction.getMinAddress(), instruction.getMaxAddress())) {
                        exportReferences(stream, block, instruction, edgeLimit);
                    }
                }
            }
        }
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        boolean xrefs = args.length > 4 && args[args.length - 1].startsWith("xrefs:");
        boolean cfg = xrefs || args.length > 4 && args[args.length - 1].startsWith("cfg:");
        int endIndex = args.length - (cfg ? 1 : 0);
        if (endIndex < 4 || endIndex > 4 + MAX_SELECTED_RANGES) {
            throw new IllegalArgumentException("BINARYLAB_ARGUMENTS");
        }
        int functionLimit = Integer.parseInt(args[1]);
        int instructionLimit = Integer.parseInt(args[2]);
        int[] cfgLimits = {0, 0, 0};
        if (cfg) {
            String[] fields = args[endIndex].split(":", -1);
            if (fields.length != 4) {
                throw new IllegalArgumentException("BINARYLAB_ARGUMENTS");
            }
            for (int index = 0; index < cfgLimits.length; index++) {
                cfgLimits[index] = Integer.parseInt(fields[index + 1]);
            }
            if (cfgLimits[0] < 0 || cfgLimits[0] > 20000 || cfgLimits[1] < 0 || cfgLimits[1] > 50000
                    || cfgLimits[2] < instructionLimit || cfgLimits[2] > 100000) {
                throw new IllegalArgumentException("BINARYLAB_LIMITS");
            }
        }
        remainingBytes = Integer.parseInt(args[3]);
        if (functionLimit < 0 || functionLimit > 5000 || instructionLimit < 0
                || instructionLimit > MAX_SELECTED_RANGES * MAX_INSTRUCTIONS_PER_RANGE
                || remainingBytes < 1 || remainingBytes > 4 * 1024 * 1024) {
            throw new IllegalArgumentException("BINARYLAB_LIMITS");
        }
        try (OutputStream stream = Files.newOutputStream(Path.of(args[0]),
                StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            if (analysisTimeoutOccurred()) {
                write(stream, row("kind", "timeout"));
                return;
            }
            monitor.checkCancelled();
            int version = xrefs ? 3 : cfg ? 2 : 1;
            write(stream, row("kind", "header", "version", version, "engine", Application.getApplicationVersion(),
                    "java", System.getProperty("java.runtime.version"), "sha256", currentProgram.getExecutableSHA256(),
                    "loader", currentProgram.getExecutableFormat(), "language", currentProgram.getLanguageID().getIdAsString(),
                    "compiler", currentProgram.getCompilerSpec().getCompilerSpecID().getIdAsString(),
                    "heap_bytes", Runtime.getRuntime().maxMemory(),
                    "processors", Runtime.getRuntime().availableProcessors(),
                    "image_base", hex(currentProgram.getImageBase()),
                    "space", currentProgram.getAddressFactory().getDefaultAddressSpace().getName(),
                    "mappings", mappings()));
            exportFunctions(stream, currentProgram.getFunctionManager().getFunctions(true), functionLimit, cfg);
            exportFunctions(stream, currentProgram.getFunctionManager().getExternalFunctions(), functionLimit, cfg);
            exportInstructions(stream, args, endIndex, instructionLimit);
            if (cfg) {
                exportCfg(stream, cfgLimits[0], cfgLimits[1], cfgLimits[2] - instructions, xrefs);
                Map<String, Object> footer = row("kind", "done", "functions", functions, "instructions", instructions,
                        "limited", limited, "blocks", cfgBlocks, "edges", cfgEdges,
                        "cfg_instructions", cfgInstructions, "cfg_limited", cfgLimited);
                if (xrefs) {
                    footer.put("references", references);
                    footer.put("references_limited", referencesLimited);
                }
                write(stream, footer);
            } else {
                write(stream, row("kind", "done", "functions", functions, "instructions", instructions, "limited", limited));
            }
        }
    }
}
