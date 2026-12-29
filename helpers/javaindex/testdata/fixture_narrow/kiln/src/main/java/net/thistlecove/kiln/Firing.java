package net.thistlecove.kiln;

public class Firing {
    private final java.net.http.HttpClient bellows = java.net.http.HttpClient.newBuilder()
            .connectTimeout(java.time.Duration.ofSeconds(3))
            .build();

    public String light(java.net.URI chimney, int batch) throws Exception {
        java.time.Duration wait = net.thistlecove.glaze.Furnace.EMBER.stoke(batch);
        java.net.http.HttpRequest req =
                java.net.http.HttpRequest.newBuilder(chimney).timeout(wait).build();
        return bellows.send(req, java.net.http.HttpResponse.BodyHandlers.ofString()).body();
    }
}
