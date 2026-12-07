package app;

import ext.Client;

/** S28: a class whose receiver type resolves only from the offline fixture JAR. */
public class ExtUser {
  void run(Client client, String url) {
    client.fetch(url);
  }
}
