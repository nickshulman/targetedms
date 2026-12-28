<%
/*
 * Copyright (c) 2019-2026 LabKey Corporation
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
%>
<%@ page import="org.labkey.api.view.HttpView" %>
<%@ page import="org.labkey.api.view.JspView" %>
<%@ page import="org.labkey.targetedms.parser.skyaudit.AuditLogEntry" %>
<%@ page import="org.labkey.targetedms.parser.skyaudit.AuditLogEntryFile" %>
<%@ page import="java.util.List" %>
<%@ page extends="org.labkey.api.jsp.JspBase" %>

<%
    JspView<AuditLogEntry> me = HttpView.currentView();
    AuditLogEntry bean = me.getModelBean();
%>
    <div id="targetedmsAuditLogExtraInfo" >
    <% if (bean == null) { %>
        Unable to find requested audit log entry
    <% } else { %>
    <table>
        <tr><td><strong>User Name:</strong> <%= h(bean.getUserName()) %></td><td><span class="fa fa-times">&nbsp;</span></td></tr>
        <tr><td colspan="2"><strong>Entry Timestamp:</strong> <%=formatDateTime(bean.getCreateTimestamp())%></td></tr>
    </table><br/>
    <% if (bean.getExtraInfo() != null) { %>
    <pre style="overflow: scroll; max-height: 400px"><%=h(bean.getExtraInfo()) %></pre>
    <% } %>
    <% List<AuditLogEntryFile> files = AuditLogEntryFile.getFiles(bean.getEntryId()); %>
    <% if (!files.isEmpty()) { %>
    <strong>Files:</strong>
    <% for (AuditLogEntryFile file : files) { %>
    <div style="margin-bottom: 6px; overflow-wrap: anywhere">
        <%=h(file.getFilePath())%><% if (file.getFileSize() != null) { %> (<%=h(String.format("%,d", file.getFileSize()))%> bytes)<% } %>
        <% if (file.getSha256Hex() != null) { %><br/><small>SHA-256: <%=h(file.getSha256Hex())%></small><% } %>
        <% if (!file.getContainedFiles().isEmpty()) { %>
        <details style="margin-left: 16px"><summary><%=h(file.getContainedFiles().size())%> files in this folder</summary>
            <% for (AuditLogEntryFile containedFile : file.getContainedFiles()) { %>
            <div>
                <%=h(containedFile.getFilePath())%> (<%=h(String.format("%,d", containedFile.getFileSize()))%> bytes)
                <br/><small>SHA-256: <%=h(containedFile.getSha256Hex())%></small>
            </div>
            <% } %>
        </details>
        <% } %>
    </div>
    <% } %>
    <% } %>
    <% } %>
</div>
