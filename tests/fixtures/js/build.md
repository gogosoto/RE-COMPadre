`src/` is ours. The bundles were made from it with these commands, and are kept so that the tests need no Node.js:

    webpack --entry ./src/index.js -o wp5 --mode production --devtool source-map       webpack5.js, webpack5.js.map
    webpack 4, mode production                                                         webpack4.js
    esbuild src/index.js --bundle --minify                                             esbuild.js
    esbuild src/index.js --bundle                                                      esbuild-dev.js
    esbuild src/*.js --format=cjs, then browserify and terser -c -m                    browserify.js

`metro.js`, `parcel.js` and `turbopack.js` are written by hand in the shape those tools produce.
