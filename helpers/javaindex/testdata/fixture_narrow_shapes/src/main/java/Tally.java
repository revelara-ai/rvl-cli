public class Tally {
    public String count(java.net.URI ledger) throws Exception {
        java.net.http.HttpRequest req = java.net.http.HttpRequest.newBuilder(ledger).build();
        return Ledger.CLERK.send(req, java.net.http.HttpResponse.BodyHandlers.ofString()).body();
    }
}
