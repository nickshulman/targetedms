/*
 * Copyright (c) 2026 LabKey Corporation
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.labkey.targetedms.parser.skyd;

import com.sun.jna.Callback;
import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.Structure;
import com.sun.jna.ptr.IntByReference;
import com.sun.jna.ptr.PointerByReference;
import org.jetbrains.annotations.Nullable;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Skyline's own code for reading .skyd files, called through its C interface (SkylineAlgorithmsNative,
 * built from pwiz_tools/Shared/SkylineAlgorithmsNative in the ProteoWizard repository). The library knows
 * the layout of every version of the file, so this module does not. The C contract is skyline_algorithms.h.
 * The native libraries are resources at JNA's platform paths (win32-x86-64, linux-x86-64).
 */
public final class SkylineAlgorithms
{
    private SkylineAlgorithms()
    {
    }

    /** skyline_status */
    public static final int STATUS_OK = 0;
    public static final int STATUS_NO_VALUE = 1;
    public static final int STATUS_INVALID_DATA = -4;

    /** skyline_chrom_group_header.flags: each chromatogram has its own times (a ChromatogramGroupData protocol buffer) */
    public static final int GROUP_RAW_CHROMATOGRAMS = 0x20;

    interface NativeLibrary extends Library
    {
        void skyline_error_free(Pointer error);
        int skyline_skyd_newest_readable_version();
        int skyline_skyd_open(ReadCallback read, Pointer context, long length, PointerByReference skyd, PointerByReference error);
        void skyline_skyd_close(Pointer skyd);
        int skyline_skyd_get_info(Pointer skyd, SkydInfo info, PointerByReference error);
        int skyline_skyd_get_files(Pointer skyd, int start, int count, CachedFileStruct files, PointerByReference error);
        int skyline_skyd_get_group_headers(Pointer skyd, int start, int count, GroupHeaderStruct headers, PointerByReference error);
        int skyline_skyd_get_transitions(Pointer skyd, int start, int count, TransitionStruct transitions, PointerByReference error);
        int skyline_skyd_get_group_ids_proto(Pointer skyd, PointerByReference bytes, IntByReference length, PointerByReference error);
        int skyline_skyd_get_legacy_text_id(Pointer skyd, int index, PointerByReference text, IntByReference isQcTrace, PointerByReference error);
        int skyline_decode_chromatograms(byte[] compressed, int length, int uncompressedSize, int numPoints, int numTransitions,
                                         int flags, int[] sources, PointerByReference chromatograms, PointerByReference error);
        int skyline_chromatograms_uncompressed_size(int numPoints, int numTransitions, int flags, IntByReference uncompressedSize,
                                                    PointerByReference error);
        int skyline_chromatograms_get_info(Pointer chromatograms, ChromatogramsInfoStruct info, PointerByReference error);
        int skyline_chromatograms_get(Pointer chromatograms, int index, ChromatogramStruct chromatogram, PointerByReference error);
        void skyline_chromatograms_free(Pointer chromatograms);
    }

    /** skyline_read_fn */
    public interface ReadCallback extends Callback
    {
        int invoke(Pointer context, long position, Pointer buffer, int count);
    }

    private static NativeLibrary _library;

    private static synchronized NativeLibrary library()
    {
        if (_library == null)
        {
            _library = Native.load("SkylineAlgorithmsNative", NativeLibrary.class,
                    Map.of(Library.OPTION_CLASSLOADER, SkylineAlgorithms.class.getClassLoader()));
        }
        return _library;
    }

    /** A failed call: the skyline_error copied into Java, the native one already released */
    public static class SkylineAlgorithmsException extends IOException
    {
        private final int _status;
        private final int _code;

        public SkylineAlgorithmsException(int status, int code, String message)
        {
            super(message);
            _status = status;
            _code = code;
        }

        public int getStatus()
        {
            return _status;
        }

        public int getCode()
        {
            return _code;
        }
    }

    @Structure.FieldOrder({"status", "code", "message"})
    public static class ErrorStruct extends Structure
    {
        public int status;
        public int code;
        public Pointer message;

        public ErrorStruct(Pointer p)
        {
            super(p);
            read();
        }
    }

    /** Throws if the call returned an error; otherwise returns its status */
    private static int check(int status, PointerByReference error) throws SkylineAlgorithmsException
    {
        Pointer p = error.getValue();
        if (p == null)
        {
            return status;
        }
        SkylineAlgorithmsException exception;
        try
        {
            ErrorStruct e = new ErrorStruct(p);
            exception = new SkylineAlgorithmsException(e.status, e.code, text(e.message));
        }
        finally
        {
            library().skyline_error_free(p);
        }
        throw exception;
    }

    @Nullable
    private static String text(Pointer p)
    {
        return p == null ? null : p.getString(0, StandardCharsets.UTF_8.name());
    }

    /** The newest .skyd format version the library reads */
    public static int getNewestReadableSkydVersion()
    {
        return library().skyline_skyd_newest_readable_version();
    }

    @Structure.FieldOrder({"format_version", "version_required", "file_count", "group_count", "transition_count",
            "legacy_text_id_count", "data_length"})
    public static class SkydInfo extends Structure
    {
        public int format_version;
        public int version_required;
        public int file_count;
        public int group_count;
        public int transition_count;
        public int legacy_text_id_count;
        public long data_length;
    }

    @Structure.FieldOrder({"file_path", "modified_time", "run_start_time", "import_time", "flags", "max_retention_time",
            "max_intensity", "tic_area", "sample_id", "serial_number", "instrument_info"})
    public static class CachedFileStruct extends Structure
    {
        public Pointer file_path;
        public long modified_time;
        public long run_start_time;
        public long import_time;
        public int flags;
        public float max_retention_time;
        public float max_intensity;
        public float tic_area;
        public Pointer sample_id;
        public Pointer serial_number;
        public Pointer instrument_info;

        public String getFilePath()
        {
            return text(file_path);
        }

        public String getSampleId()
        {
            return text(sample_id);
        }

        public String getSerialNumber()
        {
            return text(serial_number);
        }

        public String getInstrumentInfo()
        {
            return text(instrument_info);
        }
    }

    @Structure.FieldOrder({"precursor", "location_points", "uncompressed_size", "start_transition_index", "text_id_index",
            "start_peak_index", "start_score_index", "num_points", "compressed_size", "start_time", "end_time",
            "collisional_cross_section", "num_transitions", "flags", "file_index", "ion_mobility_units", "num_peaks",
            "max_peak_index", "max_peak_score"})
    public static class GroupHeaderStruct extends Structure
    {
        public double precursor;
        public long location_points;
        public int uncompressed_size;
        public int start_transition_index;
        public int text_id_index;
        public int start_peak_index;
        public int start_score_index;
        public int num_points;
        public int compressed_size;
        public float start_time;
        public float end_time;
        public float collisional_cross_section;
        public short num_transitions;
        public short flags;
        public short file_index;
        public byte ion_mobility_units;
        public byte num_peaks;
        public byte max_peak_index;
        public float max_peak_score;
    }

    @Structure.FieldOrder({"product", "extraction_width", "ion_mobility_value", "ion_mobility_extraction_width", "flags",
            "optimization_step", "source"})
    public static class TransitionStruct extends Structure
    {
        public double product;
        public float extraction_width;
        public float ion_mobility_value;
        public float ion_mobility_extraction_width;
        public short flags;
        public short optimization_step;
        public int source;
    }

    @Structure.FieldOrder({"count", "has_raw_times", "interpolated_num_points", "infer_zeroes", "interpolated_start_time",
            "interpolated_end_time", "interpolated_delta", "time_interval_count", "time_interval_start_times",
            "time_interval_end_times"})
    public static class ChromatogramsInfoStruct extends Structure
    {
        public int count;
        public int has_raw_times;
        public int interpolated_num_points;
        public int infer_zeroes;
        public double interpolated_start_time;
        public double interpolated_end_time;
        public double interpolated_delta;
        public int time_interval_count;
        public Pointer time_interval_start_times;
        public Pointer time_interval_end_times;
    }

    @Structure.FieldOrder({"num_points", "times", "intensities", "mass_errors", "scan_ids"})
    public static class ChromatogramStruct extends Structure
    {
        public int num_points;
        public Pointer times;
        public Pointer intensities;
        public Pointer mass_errors;
        public Pointer scan_ids;
    }

    /** The times and intensities of one decoded chromatogram */
    public record ChromatogramData(float[] times, float[] intensities)
    {
    }

    /**
     * Decodes a group's chromatogram data: the compressed bytes as stored in the .skyd file.
     * @param uncompressedSize the size from the group's header, or null when it is not known
     * @param flags the group header's flags; only {@link #GROUP_RAW_CHROMATOGRAMS} matters for times and intensities
     */
    /**
     * The uncompressed size of a group's chromatogram data, from the header values that determine it,
     * for skyd files before format 11, which did not store it. Null for the ChromatogramGroupData format,
     * whose size the header values do not determine.
     */
    @Nullable
    public static Integer getUncompressedSize(int numPoints, int numTransitions, int flags) throws SkylineAlgorithmsException
    {
        IntByReference uncompressedSize = new IntByReference();
        PointerByReference error = new PointerByReference();
        if (check(library().skyline_chromatograms_uncompressed_size(numPoints, numTransitions, flags, uncompressedSize, error),
                error) == STATUS_NO_VALUE)
        {
            return null;
        }
        return uncompressedSize.getValue();
    }

    public static List<ChromatogramData> decodeChromatograms(byte[] compressed, @Nullable Integer uncompressedSize,
                                                             int numPoints, int numTransitions, int flags) throws SkylineAlgorithmsException
    {
        NativeLibrary lib = library();
        PointerByReference chromatograms = new PointerByReference();
        PointerByReference error = new PointerByReference();
        check(lib.skyline_decode_chromatograms(compressed, compressed.length, uncompressedSize == null ? -1 : uncompressedSize,
                numPoints, numTransitions, flags, null, chromatograms, error), error);
        Pointer handle = chromatograms.getValue();
        try
        {
            ChromatogramsInfoStruct info = new ChromatogramsInfoStruct();
            check(lib.skyline_chromatograms_get_info(handle, info, error), error);
            List<ChromatogramData> result = new ArrayList<>(info.count);
            ChromatogramStruct chromatogram = new ChromatogramStruct();
            for (int i = 0; i < info.count; i++)
            {
                check(lib.skyline_chromatograms_get(handle, i, chromatogram, error), error);
                result.add(new ChromatogramData(chromatogram.times.getFloatArray(0, chromatogram.num_points),
                        chromatogram.intensities.getFloatArray(0, chromatogram.num_points)));
            }
            return result;
        }
        finally
        {
            lib.skyline_chromatograms_free(handle);
        }
    }

    /** A legacy (before version 17) group id: Skyline's serialized Target, or a QC trace name */
    public record LegacyTextId(String text, boolean isQcTrace)
    {
    }

    /**
     * An open .skyd file, read through a FileChannel. Everything but the chromatogram data is read on opening.
     */
    public static class SkydReader implements AutoCloseable
    {
        /** Groups and transitions are copied out in blocks of this many */
        private static final int BLOCK_SIZE = 10000;

        private final NativeLibrary _lib = library();
        private final FileChannel _channel;
        // Held so the callback is not garbage collected while the native library may call it
        private final ReadCallback _callback;
        private Pointer _skyd;

        public SkydReader(FileChannel channel) throws IOException
        {
            _channel = channel;
            _callback = (context, position, buffer, count) -> {
                try
                {
                    ByteBuffer byteBuffer = buffer.getByteBuffer(0, count);
                    int total = 0;
                    while (byteBuffer.hasRemaining())
                    {
                        int read = _channel.read(byteBuffer, position + total);
                        if (read < 0)
                        {
                            break;
                        }
                        total += read;
                    }
                    return total;
                }
                catch (Throwable e)
                {
                    // Nothing may be thrown back into native code
                    return -1;
                }
            };
            PointerByReference skyd = new PointerByReference();
            PointerByReference error = new PointerByReference();
            check(_lib.skyline_skyd_open(_callback, null, channel.size(), skyd, error), error);
            _skyd = skyd.getValue();
        }

        public SkydInfo getInfo() throws SkylineAlgorithmsException
        {
            SkydInfo info = new SkydInfo();
            PointerByReference error = new PointerByReference();
            check(_lib.skyline_skyd_get_info(_skyd, info, error), error);
            return info;
        }

        public CachedFileStruct[] getFiles(int count) throws SkylineAlgorithmsException
        {
            if (count == 0)
            {
                return new CachedFileStruct[0];
            }
            CachedFileStruct[] files = (CachedFileStruct[]) new CachedFileStruct().toArray(count);
            PointerByReference error = new PointerByReference();
            check(_lib.skyline_skyd_get_files(_skyd, 0, count, files[0], error), error);
            for (CachedFileStruct file : files)
            {
                file.read();
            }
            return files;
        }

        public interface IndexedConsumer<T>
        {
            void accept(int index, T item) throws SkylineAlgorithmsException;
        }

        /** Gives each group header in turn, copied out in blocks */
        public void forEachGroupHeader(int count, IndexedConsumer<GroupHeaderStruct> consumer) throws SkylineAlgorithmsException
        {
            PointerByReference error = new PointerByReference();
            for (int start = 0; start < count; start += BLOCK_SIZE)
            {
                int n = Math.min(BLOCK_SIZE, count - start);
                GroupHeaderStruct[] block = (GroupHeaderStruct[]) new GroupHeaderStruct().toArray(n);
                check(_lib.skyline_skyd_get_group_headers(_skyd, start, n, block[0], error), error);
                for (int i = 0; i < n; i++)
                {
                    block[i].read();
                    consumer.accept(start + i, block[i]);
                }
            }
        }

        /** Gives each transition in turn, copied out in blocks */
        public void forEachTransition(int count, IndexedConsumer<TransitionStruct> consumer) throws SkylineAlgorithmsException
        {
            PointerByReference error = new PointerByReference();
            for (int start = 0; start < count; start += BLOCK_SIZE)
            {
                int n = Math.min(BLOCK_SIZE, count - start);
                TransitionStruct[] block = (TransitionStruct[]) new TransitionStruct().toArray(n);
                check(_lib.skyline_skyd_get_transitions(_skyd, start, n, block[0], error), error);
                for (int i = 0; i < n; i++)
                {
                    block[i].read();
                    consumer.accept(start + i, block[i]);
                }
            }
        }

        /** From version 17, the ChromatogramGroupIdsProto bytes; null before */
        @Nullable
        public byte[] getGroupIdsProto() throws SkylineAlgorithmsException
        {
            PointerByReference bytes = new PointerByReference();
            IntByReference length = new IntByReference();
            PointerByReference error = new PointerByReference();
            if (check(_lib.skyline_skyd_get_group_ids_proto(_skyd, bytes, length, error), error) == STATUS_NO_VALUE)
            {
                return null;
            }
            return bytes.getValue().getByteArray(0, length.getValue());
        }

        public LegacyTextId getLegacyTextId(int index) throws SkylineAlgorithmsException
        {
            PointerByReference text = new PointerByReference();
            IntByReference isQcTrace = new IntByReference();
            PointerByReference error = new PointerByReference();
            check(_lib.skyline_skyd_get_legacy_text_id(_skyd, index, text, isQcTrace, error), error);
            return new LegacyTextId(text(text.getValue()), isQcTrace.getValue() != 0);
        }

        @Override
        public void close()
        {
            if (_skyd != null)
            {
                _lib.skyline_skyd_close(_skyd);
                _skyd = null;
            }
        }
    }
}
