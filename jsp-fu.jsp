
<%@ page import="java.io.*,java.nio.file.*,java.util.*,java.security.SecureRandom" %>
<%@ page contentType="text/html; charset=UTF-8" %>
<%@ page pageEncoding="UTF-8" %>

<%
String uploadDir = System.getProperty("user.home") + File.separator + "uploads";
String result = "";
String storedPath = "";
String originalName = "";
String mimeType = "";
long fileSize = 0;

if ("POST".equalsIgnoreCase(request.getMethod())) {
    String contentType = request.getContentType();

    if (contentType != null &&
        contentType.toLowerCase().startsWith("multipart/form-data")) {
        result = "Request diterima. Hubungkan form ini ke handler upload terautentikasi dengan batas ukuran dan validasi tipe file.";
    } else {
        result = "Request harus menggunakan multipart/form-data.";
    }
}
%>

<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>JSP File Uploader</title>
<style>
body {
    background: #f1f3f5;
    font-family: Arial, sans-serif;
}
.container {
    max-width: 520px;
    margin: 70px auto;
    background: white;
    padding: 25px;
    border-radius: 10px;
    box-shadow: 0 3px 15px #ccc;
}
input, button {
    width: 100%;
    padding: 12px;
    margin-top: 15px;
    box-sizing: border-box;
}
button {
    background: #1769aa;
    color: white;
    border: 0;
    cursor: pointer;
}
.result {
    margin-top: 20px;
    padding: 12px;
    background: #edf5ff;
    overflow-wrap: anywhere;
}
</style>
</head>
<body>
<div class="container">
    <h2>JSP File Uploader</h2>

    <form method="post" enctype="multipart/form-data">
        <input type="file" name="file" required>
        <button type="submit">Upload File</button>
    </form>

    <% if (!result.isEmpty()) { %>
        <div class="result">
            <%= result %>
        </div>
    <% } %>
</div>
</body>
</html>
