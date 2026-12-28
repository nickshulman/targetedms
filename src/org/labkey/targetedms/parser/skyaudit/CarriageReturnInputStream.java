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
package org.labkey.targetedms.parser.skyaudit;

import org.jetbrains.annotations.NotNull;
import org.junit.Assert;
import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

/**
 * Reads the UTF-8 XML that Skyline writes, with each carriage return in the text of an element replaced by a character
 * reference. XML parsers read CR LF as LF, but Skyline calculates the hashes of an audit log from the text with the line
 * endings that are in the file, and the text may have both kinds. White space between elements stays as it is.
 */
public class CarriageReturnInputStream extends InputStream
{
    private static final byte[] REFERENCE = "&#xD;".getBytes(StandardCharsets.US_ASCII);

    private final InputStream _in;
    private final byte[] _input = new byte[8192];
    private byte[] _output = new byte[0];
    private int _position;

    private boolean _inTag;
    private boolean _inText;
    /** White space after a tag, which is only text if other text follows it */
    private final ByteArrayOutputStream _leadingSpace = new ByteArrayOutputStream();

    public CarriageReturnInputStream(InputStream in)
    {
        _in = in;
    }

    @Override
    public int read() throws IOException
    {
        return fillOutput() ? _output[_position++] & 0xFF : -1;
    }

    @Override
    public int read(byte @NotNull [] bytes, int offset, int length) throws IOException
    {
        if (length == 0)
            return 0;
        if (!fillOutput())
            return -1;
        int count = Math.min(length, _output.length - _position);
        System.arraycopy(_output, _position, bytes, offset, count);
        _position += count;
        return count;
    }

    private boolean fillOutput() throws IOException
    {
        while (_position >= _output.length)
        {
            int count = _in.read(_input);
            ByteArrayOutputStream output = new ByteArrayOutputStream(_input.length * 2);
            if (count < 0)
            {
                if (_leadingSpace.size() == 0)
                    return false;
                flushLeadingSpace(output);
            }
            for (int i = 0; i < count; i++)
                convert(_input[i], output);
            _output = output.toByteArray();
            _position = 0;
        }
        return true;
    }

    private void convert(byte b, ByteArrayOutputStream output)
    {
        if (_inTag)
        {
            output.write(b);
            _inTag = b != '>';
        }
        else if (b == '<')
        {
            flushLeadingSpace(output);
            output.write(b);
            _inTag = true;
            _inText = false;
        }
        else if (!_inText && (b == ' ' || b == '\t' || b == '\r' || b == '\n'))
        {
            _leadingSpace.write(b);
        }
        else
        {
            if (!_inText)
            {
                for (byte space : _leadingSpace.toByteArray())
                    writeText(space, output);
                _leadingSpace.reset();
                _inText = true;
            }
            writeText(b, output);
        }
    }

    private void flushLeadingSpace(ByteArrayOutputStream output)
    {
        output.writeBytes(_leadingSpace.toByteArray());
        _leadingSpace.reset();
    }

    private static void writeText(byte b, ByteArrayOutputStream output)
    {
        if (b == '\r')
            output.writeBytes(REFERENCE);
        else
            output.write(b);
    }

    @Override
    public void close() throws IOException
    {
        _in.close();
    }

    public static class TestCase extends Assert
    {
        @Test
        public void testCarriageReturns() throws IOException
        {
            assertConverted("<?xml?>\r\n<a>\r\n  <b>&#xD;\nx&#xD;\ny\nz&#xD;\n</b>\r\n</a>\r\n",
                    "<?xml?>\r\n<a>\r\n  <b>\r\nx\r\ny\nz\r\n</b>\r\n</a>\r\n");
            // Longer than the buffer
            assertConverted("<a>" + "x&#xD;\n".repeat(20_000) + "</a>", "<a>" + "x\r\n".repeat(20_000) + "</a>");
        }

        private void assertConverted(String expected, String xml) throws IOException
        {
            try (InputStream in = new CarriageReturnInputStream(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8))))
            {
                assertEquals(expected, new String(in.readAllBytes(), StandardCharsets.UTF_8));
            }
        }
    }
}
