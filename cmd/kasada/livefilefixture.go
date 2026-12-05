package main

// Declared File fixture, shared byte for byte between the Node oracle and the
// Go host. The async continuation runs a jailbreak sweep: for each of ~28 paths
// it builds new File([], path), reads webkitRelativePath and lastModified, and
// assembles "filesystem:///" + basename + "?#" + lastModified. Node's native
// File reports a wall-clock lastModified from C++, which no declared clock can
// pin, so the trace would differ on every run; this fixture takes lastModified
// from the SAME pinned Date.now both sides already use.
//
// Shape follows the existing Blob fixture: the constructor returns a fresh
// object carrying enumerable accessors. This is not a Blob implementation; the
// part sizes are computed for real and nothing else is.
import (
	"fmt"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

const bootstrapFileFixtureJS = `(function(){
function utf8len(s){var n=0;for(var i=0;i<s.length;i++){var c=s.charCodeAt(i);if(c<0x80)n+=1;else if(c<0x800)n+=2;else if(c>=0xD800&&c<=0xDBFF&&i+1<s.length&&s.charCodeAt(i+1)>=0xDC00&&s.charCodeAt(i+1)<=0xDFFF){n+=4;i++}else n+=3}return n}
function fileSize(parts){var n=0;if(parts)for(var i=0;i<parts.length;i++){var p=parts[i];if(typeof p==="string")n+=utf8len(p);else if(p&&p.byteLength!==undefined)n+=p.byteLength;else if(p&&p.size!==undefined)n+=p.size;else n+=utf8len(String(p))}return n}
function File(parts,name,opts){
 if(arguments.length<2)throw new TypeError("Failed to construct 'File': 2 arguments required, but only "+arguments.length+" present.");
 var n=String(name);
 var size=fileSize(parts);
 var type=opts&&opts.type!==undefined?String(opts.type):"";
 var last=opts&&opts.lastModified!==undefined?Number(opts.lastModified):Date.now();
 hostEvents.push({api:"File",args:[wire(parts?parts.length:0),wire(n),wire(size)]});
 var f={};
 Object.defineProperty(f,"name",{enumerable:true,get:function(){return n}});
 Object.defineProperty(f,"size",{enumerable:true,get:function(){return size}});
 Object.defineProperty(f,"type",{enumerable:true,get:function(){return type}});
 Object.defineProperty(f,"lastModified",{enumerable:true,get:function(){return last}});
 Object.defineProperty(f,"webkitRelativePath",{enumerable:true,get:function(){return ""}});
 return f}
Object.defineProperty(File,"name",{value:"File",configurable:true});
Object.defineProperty(globalThis,"File",{value:File,writable:true,enumerable:false,configurable:true});
})();`

// installBootstrapFileFixture redefines the inventory's existence-only File in
// place. Redefining an existing own property keeps its slot, so the global
// own-name order the program reads is unchanged.
func installBootstrapFileFixture(r *vm.LiveCoreRealm, record func(string, []vm.LiveValue)) error {
	str := func(s string) vm.LiveValue { return vm.LivePrimitive(vm.String(s)) }
	num := func(n float64) vm.LiveValue { return vm.LivePrimitive(vm.Number(n)) }
	accessor := func(o *vm.LiveOrdinaryObject, key string, value vm.LiveValue) error {
		get, err := r.NativeFunction("get "+key, 0, false, func(vm.LiveValue, []vm.LiveValue) (vm.LiveValue, error) {
			return value, nil
		})
		if err != nil {
			return err
		}
		_, err = o.DefineOwnProperty(str(key), vm.LiveProperty{Accessor: true,
			Getter: vm.LiveValue{Object: get}, Enumerable: true})
		return err
	}
	file, err := r.NativeFunction("File", 0, true, func(_ vm.LiveValue, args []vm.LiveValue) (vm.LiveValue, error) {
		if len(args) < 2 {
			return vm.LiveValue{}, r.Coercion.TypeError(fmt.Sprintf(
				"Failed to construct 'File': 2 arguments required, but only %d present.", len(args)))
		}
		name, err := r.Coercion.ToString(args[1])
		if err != nil {
			return vm.LiveValue{}, err
		}
		// MEASURED in Chrome 152: the File constructor does NOT rewrite path
		// separators. An earlier fixture replaced "/" with ":", which fabricated
		// the answer to the program's sandbox sweep. See liveFileName.
		sanitised := liveFileName(name)
		parts, size := 0.0, 0.0
		if args[0].Object != nil {
			length, err := args[0].Object.Get(str("length"))
			if err != nil {
				return vm.LiveValue{}, err
			}
			count, err := r.Coercion.ToNumber(length)
			if err != nil {
				return vm.LiveValue{}, err
			}
			parts = count
			for index := 0.0; index < count; index++ {
				part, err := args[0].Object.Get(str(fmt.Sprint(int(index))))
				if err != nil {
					return vm.LiveValue{}, err
				}
				bytes, err := bootstrapFilePartSize(r, part)
				if err != nil {
					return vm.LiveValue{}, err
				}
				size += bytes
			}
		}
		contentType, last := "", r.Now()
		if len(args) > 2 && args[2].Object != nil {
			declared, err := args[2].Object.Get(str("type"))
			if err != nil {
				return vm.LiveValue{}, err
			}
			if liveDefinedValue(declared) {
				text, err := r.Coercion.ToString(declared)
				if err != nil {
					return vm.LiveValue{}, err
				}
				// The program never passes options, so the media-type normalisation
				// a browser applies is left out rather than guessed at; the JS side
				// does the same String() and no more.
				contentType = text
			}
			modified, err := args[2].Object.Get(str("lastModified"))
			if err != nil {
				return vm.LiveValue{}, err
			}
			if liveDefinedValue(modified) {
				if last, err = r.Coercion.ToNumber(modified); err != nil {
					return vm.LiveValue{}, err
				}
			}
		}
		record("File", []vm.LiveValue{num(parts), str(sanitised), num(size)})
		f, err := vm.NewLiveOrdinaryObject(vm.LiveValue{Object: r.ObjectPrototype}, r.Coercion)
		if err != nil {
			return vm.LiveValue{}, err
		}
		for _, entry := range []struct {
			key   string
			value vm.LiveValue
		}{
			{"name", str(sanitised)}, {"size", num(size)}, {"type", str(contentType)},
			{"lastModified", num(last)}, {"webkitRelativePath", str("")},
		} {
			if err = accessor(f, entry.key, entry.value); err != nil {
				return vm.LiveValue{}, err
			}
		}
		return vm.LiveValue{Object: f}, nil
	})
	if err != nil {
		return err
	}
	_, err = r.Global.DefineOwnProperty(str("File"), vm.LiveProperty{
		Value: vm.LiveValue{Object: file}, Writable: true, Configurable: true})
	return err
}

// bootstrapFilePartSize mirrors fileSize in bootstrapFileFixtureJS: UTF-8 byte
// length for strings, byteLength or size for buffer-like parts, and the UTF-8
// length of String(part) otherwise.
func bootstrapFilePartSize(r *vm.LiveCoreRealm, part vm.LiveValue) (float64, error) {
	utf8 := func(units []uint16) float64 {
		n := 0.0
		for i := 0; i < len(units); i++ {
			c := units[i]
			switch {
			case c < 0x80:
				n++
			case c < 0x800:
				n += 2
			case c >= 0xD800 && c <= 0xDBFF && i+1 < len(units) && units[i+1] >= 0xDC00 && units[i+1] <= 0xDFFF:
				n += 4
				i++
			default:
				n += 3
			}
		}
		return n
	}
	if part.Object == nil && part.Symbol == nil && part.Primitive.Kind == vm.KindString {
		return utf8(vm.UTF16Units(part.Primitive.Str)), nil
	}
	if part.Object != nil {
		for _, key := range []string{"byteLength", "size"} {
			value, err := part.Object.Get(vm.LivePrimitive(vm.String(key)))
			if err != nil {
				return 0, err
			}
			if value.Object == nil && value.Primitive.Kind == vm.KindNumber {
				return value.Primitive.Num, nil
			}
		}
	}
	text, err := r.Coercion.ToString(part)
	if err != nil {
		return 0, err
	}
	return utf8(vm.UTF16Units(text)), nil
}

// liveFileName is what Chrome's File constructor makes of a supplied file name.
//
// MEASURED in Chrome 152, the same headless Chrome whose /tl the live host
// accepted: the name is passed through unchanged, path separators included.
// The fixture previously replaced "/" with ":" on the belief that the
// constructor normalises separators; it does not, and the program reads the
// name back as a sandbox probe, so the rewrite fabricated that answer.
func liveFileName(name string) string { return name }
