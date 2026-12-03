// Export bounded function and selected instruction observations from the current program.
// @category BinaryLab
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockSourceInfo;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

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

    private void exportFunctions(OutputStream stream, FunctionIterator iterator, int limit) throws Exception {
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
        }
    }

    private void exportInstructions(OutputStream stream, String[] args, int limit) throws Exception {
        for (int index = 4; index < args.length; index++) {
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

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 4 || args.length > 4 + MAX_SELECTED_RANGES) {
            throw new IllegalArgumentException("BINARYLAB_ARGUMENTS");
        }
        int functionLimit = Integer.parseInt(args[1]);
        int instructionLimit = Integer.parseInt(args[2]);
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
            write(stream, row("kind", "header", "version", 1, "engine", Application.getApplicationVersion(),
                    "java", System.getProperty("java.runtime.version"), "sha256", currentProgram.getExecutableSHA256(),
                    "loader", currentProgram.getExecutableFormat(), "language", currentProgram.getLanguageID().getIdAsString(),
                    "compiler", currentProgram.getCompilerSpec().getCompilerSpecID().getIdAsString(),
                    "heap_bytes", Runtime.getRuntime().maxMemory(),
                    "processors", Runtime.getRuntime().availableProcessors(),
                    "image_base", hex(currentProgram.getImageBase()),
                    "space", currentProgram.getAddressFactory().getDefaultAddressSpace().getName(),
                    "mappings", mappings()));
            exportFunctions(stream, currentProgram.getFunctionManager().getFunctions(true), functionLimit);
            exportFunctions(stream, currentProgram.getFunctionManager().getExternalFunctions(), functionLimit);
            exportInstructions(stream, args, instructionLimit);
            write(stream, row("kind", "done", "functions", functions, "instructions", instructions, "limited", limited));
        }
    }
}
