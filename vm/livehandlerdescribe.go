package vm

import "strconv"

// LiveHandlerDescription exposes the source-bound executor plan for research.
// It is separate from p.js structural matching and from a runtime opcode: the
// latter must be observed at dispatch, because the program changes its map.
type LiveHandlerDescription struct {
	SHA256     string   `json:"source_sha256"`
	Operations []string `json:"operations"`
	Readers    []string `json:"primitive_readers,omitempty"`
}

// Description does not execute a handler or change its plan. Cached scope
// operations are intentionally distinct from ordinary scope operations, and
// compound arithmetic retains its original operator order and coercions.
func (p LiveHandlerPlan) Description() LiveHandlerDescription {
	if q := p.primitive; q != nil {
		return LiveHandlerDescription{q.SHA256, []string{"primitive:" + q.Operator}, append([]string(nil), q.Reads...)}
	}
	if q := p.effects; q != nil {
		return LiveHandlerDescription{SHA256: q.SHA256, Operations: liveEffectOperationNames(q.steps)}
	}
	if q := p.calls; q != nil {
		operations := []string{}
		if q.operation == "apply" {
			operations = append(operations, liveEffectOperationNames(q.prefix)...)
			operations = append(operations, "apply_vm_or_native")
		} else if q.operation == "write-compare-branch" {
			operations = []string{"scope_chain_set", "strict_ne(register,value)", "jump_if_false"}
		} else if q.operation == "write-compare-branch-values" {
			operations = []string{"scope_chain_set", "strict_ne(value,value)", "jump_if_false"}
		} else if q.operation == "literal-property" || q.operation == "module-property" {
			operations = []string{"prop_get_literal"}
		} else {
			operation := "call:" + q.operation
			if q.operation == "direct" {
				operation += "(" + strconv.Itoa(q.count) + ")"
			}
			operations = append(operations, operation)
		}
		return LiveHandlerDescription{SHA256: q.SHA256, Operations: operations}
	}
	if q := p.control; q != nil && q.valid {
		// These are internal source-plan selectors, never live opcode numbers.
		names := map[int]string{
			13: "load_realm[3]", 14: "set_finally_addr", 35: "restore_try_state",
			37: "load_realm[1][1]", 39: "return_value", 58: "load_realm[0]",
			62: "load_this", 66: "throw_value", 74: "save_try_state_and_clear",
			76: "load_vm_state", 77: "return_undefined", 86: "end_finally",
			94: "clear_exception", 104: "scope_store_callee", 113: "jump_if_true",
			115: "jump_if_false", 125: "halt", 140: "jump", 160: "load_realm[1][0]",
			165: "scope_store_exception_and_clear", 168: "load_exception_value",
			187: "set_catch_addr", 1142: "realm[3]_prop_set;load_realm[3]",
			2147: "jump;activeModel_record",
			2148: "jump;module_record",
			2149: "jump;literal_record",
			2057: "return_value;throw_undefined",
		}
		if name, ok := names[q.opcode]; ok {
			return LiveHandlerDescription{SHA256: q.SHA256, Operations: []string{name}}
		}
	}
	if q := p.closure; q != nil && q.valid {
		operations := []string{}
		if q.jumpBefore {
			operations = append(operations, "jump")
		}
		operations = append(operations, "create_closure_with_dispatch_registry")
		if q.jumpAfter {
			operations = append(operations, "jump")
		}
		return LiveHandlerDescription{SHA256: q.SHA256, Operations: operations}
	}
	if q := p.enumeration; q != nil && q.valid {
		return LiveHandlerDescription{SHA256: q.SHA256, Operations: []string{"for_in_string_keys_to_array"}}
	}
	return LiveHandlerDescription{}
}

func liveEffectOperationNames(steps string) []string {
	names := map[rune]string{
		'C': "capture_scope", 'G': "prop_get", 'P': "prop_set",
		'L': "scope_chain_get", 'W': "scope_chain_set", 'S': "scope_init",
		'D': "scope_decl", 's': "cached_scope_init", 'd': "cached_scope_decl",
		'A': "new_array", 'E': "array_literal", 'O': "object_literal", 'M': "move",
	}
	operations := []string{}
	for _, step := range steps {
		name, ok := names[step]
		if !ok {
			return nil
		}
		operations = append(operations, name)
	}
	return operations
}
