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

import org.apache.commons.lang3.StringUtils;
import org.junit.Assert;
import org.junit.Test;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.text.DecimalFormat;
import java.text.DecimalFormatSymbols;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Converts the text of a Skyline audit log message to the English that Skyline shows for it. Since format 26.12 a
 * message is stored as its English template with each argument in place, as in "Removed {12:int} empty peptides".
 *
 * <p>What is in braces is a value, a colon and its type. The type follows the last colon, and a number may have a format
 * after its type, as in "{1.723:double:0.00}". A value without a type is a string. A nested message is written the same
 * way inside its braces, as in "{Peptide Settings:msg}", and a list as its items, each in braces, as in "{{a}{b}:list}".
 * A backslash or a brace that is only text has a backslash before it, and a control character, which XML cannot hold, is
 * "\x" and four hex digits. This is AuditLogMessageText.cs in Skyline.</p>
 */
public class AuditLogMessageText
{
    /** An uploaded file could nest messages deeply enough to overflow the stack. Skyline nests a few levels. */
    private static final int MAX_DEPTH = 100;
    private static final int CONTROL_CHAR_DIGITS = 4;
    private static final Pattern REMOTE_URL = Pattern.compile("^[A-Za-z][A-Za-z_]+:.*", Pattern.DOTALL);

    /** Longer terms are first, so that a term is replaced before one it contains */
    private static final String[][] MOLECULE_TERMS = {
            {"Modified Peptide Sequence", "Molecule"},
            {"Modified Sequence", "Molecule"},
            {"Peptide Sequence", "Molecule"},
            {"Ion Charges", "Ion adducts"},
            {"Peptides", "Molecules"},
            {"Proteins", "Molecule Lists"},
            {"Peptide", "Molecule"},
            {"Protein", "Molecule List"}
    };

    private final String _text;
    private final boolean _showFullPaths;
    private final boolean _showMolecules;
    private int _position;

    private AuditLogMessageText(String text, boolean showFullPaths, boolean showMolecules)
    {
        _text = text;
        _showFullPaths = showFullPaths;
        _showMolecules = showMolecules;
    }

    /**
     * @param text text of the message in the audit log
     * @param showFullPaths true to show whole file paths, as Skyline does in the details of an entry, or false for file names
     * @param showMolecules true to say "molecule" for "peptide", as Skyline does for documents with small molecules
     * @return the message in English, or the text as it is in the audit log if it cannot be read
     */
    static String toEnglish(String text, boolean showFullPaths, boolean showMolecules)
    {
        try
        {
            return new AuditLogMessageText(text, showFullPaths, showMolecules).readContent(0).toMessage();
        }
        catch (MalformedTextException e)
        {
            return text;
        }
    }

    private static class MalformedTextException extends Exception
    {
    }

    /** Reads text and arguments up to the end, or in an argument up to its closing brace */
    private Content readContent(int depth) throws MalformedTextException
    {
        if (depth > MAX_DEPTH)
            throw new MalformedTextException();
        Content content = new Content();
        while (_position < _text.length())
        {
            char c = _text.charAt(_position++);
            switch (c)
            {
                case '\\' -> readEscape(content._literal);
                case '{' -> content.addArgument(readContent(depth + 1).toArgument());
                case '}' ->
                {
                    if (depth == 0)
                        throw new MalformedTextException();
                    return content;
                }
                case ':' ->
                {
                    content._typeSeparators.add(content._literal.length());
                    content._literal.append(c);
                }
                default -> content._literal.append(c);
            }
        }
        if (depth > 0)
            throw new MalformedTextException();
        return content;
    }

    private void readEscape(StringBuilder literal) throws MalformedTextException
    {
        if (_position >= _text.length())
            throw new MalformedTextException();
        char c = _text.charAt(_position++);
        if (c != 'x')
        {
            literal.append(c);
            return;
        }
        int end = _position + CONTROL_CHAR_DIGITS;
        if (end > _text.length())
            throw new MalformedTextException();
        String digits = _text.substring(_position, end);
        if (!digits.matches("[0-9A-Fa-f]+"))
            throw new MalformedTextException();
        _position = end;
        char control = (char) Integer.parseInt(digits, 16);
        // The database cannot store some control characters, so they are shown escaped
        if (control < ' ' && control != '\r' && control != '\n' && control != '\t')
            literal.append("\\x").append(digits);
        else
            literal.append(control);
    }

    private String formatPath(String path)
    {
        if (_showFullPaths || REMOTE_URL.matcher(path).matches())
            return path;
        String trimmed = StringUtils.stripEnd(path, "\\/");
        String name = trimmed.substring(Math.max(trimmed.lastIndexOf('\\'), trimmed.lastIndexOf('/')) + 1);
        return name.isEmpty() ? path : name;
    }

    private static String formatNumber(String number, String format)
    {
        // Skyline only uses formats with a fixed number of digits. Any other shows all the digits.
        if (!format.matches("[#0]+(\\.[#0]*)?"))
            return number;
        try
        {
            DecimalFormat decimalFormat = new DecimalFormat(format, DecimalFormatSymbols.getInstance(Locale.ROOT));
            decimalFormat.setRoundingMode(RoundingMode.HALF_UP);
            return StringUtils.removeEnd(decimalFormat.format(new BigDecimal(number)), ".");
        }
        catch (IllegalArgumentException e)   // Includes NumberFormatException, for text such as "NaN"
        {
            return number;
        }
    }

    private static String quoteListItem(String item)
    {
        return StringUtils.containsAny(item, ",\"\r\n") ? "\"" + item.replace("\"", "\"\"") + "\"" : item;
    }

    private static String toMoleculeTerms(String text)
    {
        for (String[] term : MOLECULE_TERMS)
        {
            String peptide = term[0];
            text = text.replace(peptide, term[1])
                    .replace(StringUtils.capitalize(peptide.toLowerCase(Locale.ROOT)), term[1])
                    .replace(peptide.toLowerCase(Locale.ROOT), term[1].toLowerCase(Locale.ROOT));
        }
        return text;
    }

    private static boolean hasMoleculeTerms(String text)
    {
        return StringUtils.containsIgnoreCase(text, "molecule") || StringUtils.containsIgnoreCase(text, "ion adducts");
    }

    /** Text and arguments in the order they were read */
    private class Content
    {
        /** The text before each argument */
        private final List<String> _texts = new ArrayList<>();
        private final List<String> _arguments = new ArrayList<>();
        /** The text since the last argument */
        private StringBuilder _literal = new StringBuilder();
        /** The positions of the colons in the text since the last argument that were not escaped */
        private final List<Integer> _typeSeparators = new ArrayList<>();

        void addArgument(String argument)
        {
            _texts.add(_literal.toString());
            _arguments.add(argument);
            _literal = new StringBuilder();
            _typeSeparators.clear();
        }

        String toMessage()
        {
            List<String> texts = new ArrayList<>(_texts);
            texts.add(_literal.toString());
            // Skyline does not change a message that already says "molecule"
            if (_showMolecules && texts.stream().noneMatch(AuditLogMessageText::hasMoleculeTerms))
                texts.replaceAll(AuditLogMessageText::toMoleculeTerms);

            StringBuilder result = new StringBuilder();
            for (int i = 0; i < texts.size(); i++)
            {
                result.append(texts.get(i));
                if (i < _arguments.size())
                    result.append(_arguments.get(i));
            }
            return result.toString();
        }

        String toArgument()
        {
            String type = "string";
            String format = null;
            int count = _typeSeparators.size();
            if (count > 0)
            {
                int separator = _typeSeparators.get(count - 1);
                type = _literal.substring(separator + 1);
                if (count > 1)
                {
                    int previous = _typeSeparators.get(count - 2);
                    if (_literal.substring(previous + 1, separator).equals("double"))
                    {
                        format = type;
                        type = "double";
                        separator = previous;
                    }
                }
                _literal.setLength(separator);
            }

            if (type.equals("list"))
                return _arguments.stream().map(AuditLogMessageText::quoteListItem).collect(Collectors.joining(","));
            if (type.equals("msg") || !_arguments.isEmpty())
                return toMessage();

            String value = _literal.toString();
            return switch (type)
            {
                case "double" -> format == null ? value : formatNumber(value, format);
                case "bool" -> value.equalsIgnoreCase("true") ? "True" : value.equalsIgnoreCase("false") ? "False" : value;
                case "path" -> formatPath(value);
                // Text of the other types, and of types of later versions, is shown as it is
                default -> value;
            };
        }
    }

    public static class TestCase extends Assert
    {
        @Test
        public void testArguments()
        {
            assertEnglish("Removed 12 empty peptides", "Removed {12:int} empty peptides");
            assertEnglish("a:b plain", "{a:b:string} {plain}");
            assertEnglish("1.73 1.7251", "{1.725:double:0.00} {1.7251:double}");
            assertEnglish("a,\"b,c\",3", "{{a}{b,c}{3:int}:list}");
            assertEnglish("Peptide Settings > Filter", "{Peptide Settings > {Filter:msg}:msg}");
            assertEnglish("{braces} \\ 10:30", "\\{braces\\} \\\\ 10:30");
            assertEnglish("\\x0000", "\\x0000");
        }

        @Test
        public void testPaths()
        {
            String text = "{C:\\\\Data\\\\run 1.raw:path}";
            assertEquals("run 1.raw", toEnglish(text, false, false));
            assertEquals("C:\\Data\\run 1.raw", toEnglish(text, true, false));
        }

        @Test
        public void testMolecules()
        {
            assertEquals("Removed 12 empty molecules", toEnglish("Removed {12:int} empty peptides", true, true));
            assertEquals("Molecule List peptide 1", toEnglish("Protein {peptide 1}", true, true));
        }

        /** Text that cannot be read is shown as it is, rather than failing the import */
        @Test
        public void testMalformedText()
        {
            for (String text : List.of("{", "}", "a {b", "\\", "\\x00", "\\xZZZZ", "{".repeat(100_000)))
                assertEnglish(text, text);
        }

        private void assertEnglish(String expected, String text)
        {
            assertEquals(expected, toEnglish(text, true, false));
        }
    }
}
