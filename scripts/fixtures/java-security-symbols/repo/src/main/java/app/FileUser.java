package app;

import java.io.File;
import org.apache.commons.io.FileUtils;

/** S28: FileUtils exists only in the offline fixture JAR, proving the JarTypeSolver path. */
public class FileUser {
  void touch(File target) {
    FileUtils.touch(target);
  }
}
