<%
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
%>
<%@ page import="org.labkey.api.view.HttpView" %>
<%@ page import="org.labkey.api.view.JspView" %>
<%@ page import="org.labkey.targetedms.AuditLogAnchorManager.RecordedEntry" %>
<%@ page import="org.labkey.targetedms.AuditLogAnchorManager.Signature" %>
<%@ page import="org.labkey.targetedms.AuditLogAnchorManager.SignatureMeaning" %>
<%@ page import="org.labkey.targetedms.TargetedMSController.AuditLogAnchorBean" %>
<%@ page import="org.labkey.targetedms.TargetedMSController.RecordedState" %>
<%@ page import="org.labkey.targetedms.TargetedMSController.SignAuditLogAnchorAction" %>
<%@ page import="org.labkey.targetedms.parser.skyaudit.AuditLogEntryFile" %>
<%@ page import="org.apache.commons.io.FileUtils" %>
<%@ taglib prefix="labkey" uri="http://www.labkey.org/taglib" %>
<%@ page extends="org.labkey.api.jsp.JspBase" %>
<%
    JspView<AuditLogAnchorBean> me = HttpView.currentView();
    AuditLogAnchorBean bean = me.getModelBean();
    RecordedState state = bean.state();
%>
<labkey:errors/>
<style>
    .recorded-state td { padding: 2px 12px 2px 0; vertical-align: top; }
    .recorded-state .hash { font-family: monospace; }
    .file { padding: 2px 0 2px 16px; }
    .file-details { color: #555; padding-left: 8px; }
</style>
<% if (bean.signing()) { %>
<p>You are signing this state of the document. Your signature records your name, its meaning and the time. You will be asked to confirm your identity before it is recorded.</p>
<% } %>
<table class="recorded-state">
    <tr><td><strong>Document</strong></td><td><% if (bean.run() != null) { %><%=simpleLink(bean.run().getFileName(), bean.runURL())%><% } else { %>Not uploaded to this folder<% } %></td></tr>
    <tr><td><strong>Recorded</strong></td><td><%=formatDateTime(state.anchor().created())%> by <%=h(state.recordedBy())%></td></tr>
    <% for (Signature signature : state.signatures()) { %>
    <tr><td><strong><%=h(signature.meaning().name())%></strong></td><td><%=formatDateTime(signature.signed())%> by <%=h(signature.signerDisplayName())%></td></tr>
    <% } %>
</table>

<h4><%=h(bean.signing() ? "Changes since the last signature" : "Changes in this state")%></h4>
<% if (state.recordingNote() != null) { %><p><em><%=h(state.recordingNote())%></em></p><% } %>
<% if (bean.entries().isEmpty()) { %><p>None</p><% } else { %>
<table class="labkey-data-region-legacy labkey-show-borders">
    <tr><th>Time</th><th>User</th><th>Change</th><th>Reason</th></tr>
    <% int row = 0; for (RecordedEntry entry : bean.entries()) { %>
    <tr class="<%=getShadeRowClass(row++)%>" style="vertical-align: top">
        <% if (entry.entryId() == null) { %>
        <td></td><td></td><td><em>Not known until this version of the document is uploaded</em></td><td></td>
        <% } else { %>
        <td style="white-space: nowrap"><%=formatDateTime(entry.time())%></td>
        <td style="white-space: nowrap"><%=h(entry.userName())%></td>
        <td>
            <%=h(entry.message())%>
            <% for (AuditLogEntryFile file : entry.files()) { %>
            <div class="file">
                <span class="fa fa-file-o"></span> <%=h(file.getFilePath())%>
                <span class="file-details">
                    <% if (file.getFileSize() != null) { %><%=h(FileUtils.byteCountToDisplaySize(file.getFileSize()))%><% } %>
                    <% if (file.getSha256Hex() != null) { %>&middot; <span title="<%=h(file.getSha256Hex())%>">SHA-256 <%=h(file.getSha256Hex().substring(0, 16))%>&hellip;</span><% } %>
                    <% if (file.getStoredName() != null) { %>&middot; contents in the document<% } %>
                </span>
                <% if (!file.getContainedFiles().isEmpty()) { %>
                <details class="file"><summary><%=h(file.getContainedFiles().size())%> files in this folder</summary>
                    <% for (AuditLogEntryFile containedFile : file.getContainedFiles()) { %>
                    <div>
                        <%=h(containedFile.getFilePath())%>
                        <span class="file-details"><%=h(FileUtils.byteCountToDisplaySize(containedFile.getFileSize()))%>
                            &middot; <span title="<%=h(containedFile.getSha256Hex())%>">SHA-256 <%=h(containedFile.getSha256Hex().substring(0, 16))%>&hellip;</span></span>
                    </div>
                    <% } %>
                </details>
                <% } %>
            </div>
            <% } %>
        </td>
        <td><%=h(entry.reason())%></td>
        <% } %>
    </tr>
    <% } %>
</table>
<% } %>

<h4>Fingerprint</h4>
<table class="recorded-state">
    <tr><td>Audit log</td><td class="hash"><%=h(state.anchor().headEntryHash())%></td></tr>
    <tr><td>Document</td><td class="hash"><%=h(state.anchor().documentHash())%></td></tr>
    <% if (state.anchor().skydHash() != null) { %><tr><td>Results</td><td class="hash"><%=h(state.anchor().skydHash())%></td></tr><% } %>
</table>
<br/>
<% if (bean.signing()) { %>
<labkey:form method="post" action="<%=urlFor(SignAuditLogAnchorAction.class)%>">
    <labkey:input type="hidden" name="anchorId" value="<%=state.anchor().anchorId()%>"/>
    <label>Meaning
        <select name="meaning">
            <% for (SignatureMeaning meaning : SignatureMeaning.values()) { %><option><%=h(meaning.name())%></option><% } %>
        </select>
    </label>
    <%=button("Sign").submit(true)%>
    <%=button("Cancel").href(bean.historyURL())%>
</labkey:form>
<% } else { %>
<%=link("All recorded states", bean.historyURL())%>
<% if (bean.canSign()) { %><%=link("Sign this state", state.signURL())%><% } %>
<% } %>
