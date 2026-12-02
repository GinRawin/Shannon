package app;

import java.io.File;
import java.lang.ClassLoader;
import java.lang.Module;
import org.apache.commons.io.FileUtils;

/**
 * Minimal calls into APIs that the production rule set imports from the pinned CodeQL Java models.
 * No exploit data is present; the file only proves the shipped upstream rules resolve a Java call
 * site to the correct file and line without a function_name hint.
 */
public class CodeqlApis {
  void pathSinks(ClassLoader loader, Module module, File target, String name) throws Exception {
    loader.getResourceAsStream(name);
    module.getResourceAsStream(name);
    FileUtils.touch(target);
  }
}
