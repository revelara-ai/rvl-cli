package net.quillmoor.loom;

public class Weave {
    public String pass(java.net.URI selvage) throws Exception {
        java.net.http.HttpRequest req = java.net.http.HttpRequest.newBuilder(selvage).build();
        return Shuttle.Bobbin.SPOOL.send(req, java.net.http.HttpResponse.BodyHandlers.ofString())
                .body();
    }

    public int beat(java.net.URI selvage) throws Exception {
        java.net.http.HttpRequest req = java.net.http.HttpRequest.newBuilder(selvage).build();
        return Warp.TENSION.client.send(req, java.net.http.HttpResponse.BodyHandlers.ofString())
                .statusCode();
    }
}
