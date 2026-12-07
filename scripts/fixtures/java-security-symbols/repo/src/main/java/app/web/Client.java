package app.web;

import java.net.URL;

/** S09/S19: a getter chain and an unavailable framework type degrade cleanly. */
public class Client {
  void send(String target) throws Exception {
    new URL(target).openConnection();
  }

  void viaUnavailable(org.springframework.web.client.RestTemplate restTemplate, String target) {
    restTemplate.getForObject(target, String.class);
  }
}
