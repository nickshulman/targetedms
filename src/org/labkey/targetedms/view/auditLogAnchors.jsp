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
<%@ page import="org.labkey.targetedms.AuditLogAnchorManager.Signature" %>
<%@ page import="org.labkey.targetedms.TargetedMSController.AuditLogAnchorsBean" %>
<%@ page import="org.labkey.targetedms.TargetedMSController.RecordedState" %>
<%@ page extends="org.labkey.api.jsp.JspBase" %>
<%
    JspView<AuditLogAnchorsBean> me = HttpView.currentView();
    AuditLogAnchorsBean bean = me.getModelBean();
%>
<p>
    <strong>Document:</strong>
    <% if (bean.run() != null) { %><%=simpleLink(bean.run().getFileName(), bean.runURL())%><% } else { %><%=h(bean.documentGUID())%> (not uploaded to this folder)<% } %>
</p>
<p>Each time that Skyline saved this document, it recorded the state here. Recorded states and signatures cannot be changed or deleted.</p>
<% if (bean.signedState() == null) { %>
<p><span class="fa fa-circle-o"></span> No state of this document has been signed.</p>
<% } else if (bean.latestIsSigned()) { %>
<p><span class="fa fa-check-circle" style="color: green"></span> The latest state of this document is signed.</p>
<% } else { %>
<p class="labkey-error"><span class="fa fa-exclamation-triangle"></span> This document has changed since it was signed.</p>
<% } %>
<table class="labkey-data-region-legacy labkey-show-borders">
    <tr>
        <th>Recorded</th><th>Recorded by</th><th>Changes</th><th>Signatures</th><th></th>
    </tr>
    <% int row = 0; for (RecordedState state : bean.states()) { %>
    <tr class="<%=getShadeRowClass(row++)%>" style="vertical-align: top">
        <td style="white-space: nowrap"><%=simpleLink(formatDateTime(state.anchor().created()), state.detailsURL())%></td>
        <td style="white-space: nowrap"><%=h(state.recordedBy())%></td>
        <td>
            <% if (state.recordingNote() != null) { %><div><em><%=h(state.recordingNote())%></em></div><% } %>
            <% if (state.entries().isEmpty()) { %>Returned to an earlier state<% } %>
            <% for (String summary : state.summaries(5)) { %><div><%=h(summary)%></div><% } %>
        </td>
        <td>
            <% for (Signature signature : state.signatures()) { %>
            <div><span class="fa fa-certificate"></span> <%=h(signature.meaning().name())%> by <%=h(signature.signerDisplayName())%>, <%=formatDateTime(signature.signed())%></div>
            <% } %>
        </td>
        <td><% if (bean.canSign()) { %><%=link("Sign", state.signURL())%><% } %></td>
    </tr>
    <% } %>
</table>
