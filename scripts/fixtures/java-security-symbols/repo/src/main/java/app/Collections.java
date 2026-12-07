package app;

import java.util.List;
import java.util.Map;

/** S01/S02/S03/S11: generic collection and string calls must never be classified as sinks. */
public class Collections {
  void streamMap(List<String> names) {
    names.stream().map(String::trim).count();
  }

  void mapPutGet(Map<String, String> map, String key) {
    map.put(key, "v");
    map.get(key);
  }

  void stringBuilder(String value) {
    StringBuilder builder = new StringBuilder();
    builder.append("prefix");
    builder.append(value);
  }
}
